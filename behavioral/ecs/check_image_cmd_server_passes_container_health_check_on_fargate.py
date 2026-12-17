"""image-cmd-server-passes-container-health-check-on-fargate."""
from __future__ import annotations

import gzip
import hashlib
import json
import shutil
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "image-cmd-server-passes-container-health-check-on-fargate"
GROUP = "container-health"
SERVICES = ["ecs"]

# The AWS-published Amazon Linux 2023 image, pinned by its multi-architecture index digest.
_BASE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
         "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda")
_TASK_BUDGET_S = 420
_PART = 8 * 1024 * 1024

# Answers 200 only while it runs as a non-root user, on loopback only.
_SERVER = '''import http.server, os


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        code = 200 if os.getuid() != 0 else 500
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


http.server.HTTPServer(("127.0.0.1", 8080), Handler).serve_forever()
'''

_DOCKERFILE = f"""FROM {_BASE}
COPY server.py /srv/server.py
USER 1000:1000
CMD ["python3", "/srv/server.py"]
"""

_PROBE = ("python3 -c \"import sys, urllib.request; "
          "sys.exit(0 if urllib.request.urlopen('http://localhost:8080/', timeout=1).status == 200 else 1)\"")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, what: str, budget_s: float):
    """Poll ``read()`` until it returns something truthy, backing off from 2 s, under time_left."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, max(left - 5, 10)) if left is not None else budget_s)
    delay = 2.0
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)


def _docker(ctx, *args: str) -> str:
    out = subprocess.run(["docker", *args], env=ctx.subprocess_env(), capture_output=True,
                         text=True, timeout=600)
    assert out.returncode == 0, f"docker {args[0]} exited {out.returncode}: {out.stderr[-600:]!r}"
    return out.stdout


def _upload_blob(ecr, repo: str, data: bytes) -> str:
    """Upload one blob through the ECR layer API unless the repository already has it."""
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    have = ecr.batch_check_layer_availability(repositoryName=repo, layerDigests=[digest])
    if have["layers"] and have["layers"][0].get("layerAvailability") == "AVAILABLE":
        return digest
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    for first in range(0, len(data), _PART):
        chunk = data[first:first + _PART]
        ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=first,
                              partLastByte=first + len(chunk) - 1, layerPartBlob=chunk)
    done = ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    assert done["layerDigest"] == digest, f"ECR stored layer {done['layerDigest']!r}, sent {digest!r}"
    return digest


def _push(ecr, repo: str, saved: Path, tag: str) -> str:
    """Push a `docker save` archive as a schema 2 manifest; returns the manifest digest."""
    with tarfile.open(saved) as tar:
        entry = json.load(tar.extractfile("manifest.json"))[0]
        config = tar.extractfile(entry["Config"]).read()
        layers = []
        for name in entry["Layers"]:
            packed = gzip.compress(tar.extractfile(name).read(), mtime=0)
            layers.append({"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                           "size": len(packed), "digest": _upload_blob(ecr, repo, packed)})
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": _upload_blob(ecr, repo, config)},
        "layers": layers,
    })
    put = ecr.put_image(repositoryName=repo, imageManifest=manifest, imageTag=tag,
                        imageManifestMediaType="application/vnd.docker.distribution.manifest.v2+json")
    return put["image"]["imageId"]["imageDigest"]


def _delete_security_group(ec2, group_id: str) -> None:
    """Delete the group once the task ENIs that used it are released; bounded, with backoff."""
    delay = 2.0
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _stop_all(ctx, ecs, cluster: str, services: list[str]) -> None:
    """Delete the services, stop every task in the cluster and wait until all of them are stopped."""
    for service in services:
        try:
            ecs.update_service(cluster=cluster, service=service, desiredCount=0)
            ecs.delete_service(cluster=cluster, service=service, force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ServiceNotFoundException",
                                                     "ServiceNotActiveException"):
                raise
    for arn in ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"]:
        ecs.stop_task(cluster=cluster, task=arn)

    def gone():
        if services and any(s["status"] != "INACTIVE" for s in
                            ecs.describe_services(cluster=cluster, services=services)["services"]):
            return False
        if ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"]:
            return False
        stopped = ecs.list_tasks(cluster=cluster, desiredStatus="STOPPED")["taskArns"]
        if not stopped:
            return True
        return all(t["lastStatus"] == "STOPPED" for t in
                   ecs.describe_tasks(cluster=cluster, tasks=stopped[:100])["tasks"])

    _wait(ctx, gone, f"every task in cluster {cluster} to stop", 600)


def _healthy(ecs, cluster: str, task_arn: str):
    task = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0]
    assert task["lastStatus"] not in ("DEACTIVATING", "STOPPING", "DEPROVISIONING", "STOPPED"), (
        f"task stopped before it was healthy: {task.get('stopCode')!r} {task.get('stoppedReason')!r}")
    c = task["containers"][0]
    if (task["lastStatus"], task.get("healthStatus"), c.get("healthStatus")) == ("RUNNING", "HEALTHY", "HEALTHY"):
        return task
    return None


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """A Fargate container with no command or entry point runs its own image's CMD as a non-root
    user; a CMD-SHELL health check on that server makes the task and container HEALTHY, and a
    service on the definition completes its rollout without stopping a task for its health check.
    """
    require_tools("docker")
    ecr = ctx.client("ecr")
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    net = ctx.network()
    name = ctx.unique_name("sim2real-behav-ecshc-")

    repo = ecr.create_repository(repositoryName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
    repo = repo["repository"]
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=name, force=True),
                             "RepositoryNotFoundException"))
    assert repo["repositoryArn"] == f"arn:aws:ecr:{ctx.region}:{ctx.account}:repository/{name}", (
        f"CreateRepository returned an ARN of unexpected shape: {repo['repositoryArn']!r}")

    # Created before the build so the role has propagated by the time Fargate pulls with it.
    role = iam.create_role(
        RoleName=name, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert role["Arn"] == f"arn:aws:iam::{ctx.account}:role/{name}", f"role ARN was {role['Arn']!r}"
    iam.put_role_policy(RoleName=name, PolicyName="pull", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
            {"Effect": "Allow", "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
             "Resource": repo["repositoryArn"]}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="pull"),
                             "NoSuchEntity"))

    work = Path(tempfile.mkdtemp(prefix="sim2real-img-"))
    ctx.on_cleanup(lambda: shutil.rmtree(work))
    (work / "Dockerfile").write_text(_DOCKERFILE)
    (work / "server.py").write_text(_SERVER)
    local = f"{name}:local"
    _docker(ctx, "build", "--platform", "linux/amd64", "-t", local, str(work))
    ctx.on_cleanup(lambda: _docker(ctx, "image", "rm", "-f", local))
    _docker(ctx, "save", "-o", str(work / "image.tar"), local)
    digest = _push(ecr, name, work / "image.tar", "v1")
    assert digest.startswith("sha256:") and len(digest) == 71, f"PutImage returned digest {digest!r}"

    sg = ec2.create_security_group(
        GroupName=name, Description="sim2real tasks without inbound access", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    assert sg.startswith("sg-"), f"CreateSecurityGroup returned GroupId {sg!r}"
    ctx.on_cleanup(lambda gid=sg: _delete_security_group(ec2, gid))

    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=name), "ClusterNotFoundException"))

    td_arn = ecs.register_task_definition(
        family=name, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512", executionRoleArn=role["Arn"],
        tags=[{"key": "sim2real", "value": CHECK}],
        containerDefinitions=[{
            "name": "web", "image": f"{repo['repositoryUri']}@{digest}", "essential": True,
            "healthCheck": {"command": ["CMD-SHELL", _PROBE], "interval": 5, "timeout": 2,
                            "retries": 2}}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_definition(arn=td_arn):
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop_definition)
    assert td_arn == f"arn:aws:ecs:{ctx.region}:{ctx.account}:task-definition/{name}:1", (
        f"RegisterTaskDefinition returned an ARN of unexpected shape: {td_arn!r}")
    stored = ecs.describe_task_definition(taskDefinition=td_arn)["taskDefinition"]["containerDefinitions"][0]
    assert "command" not in stored and "entryPoint" not in stored, (
        f"the stored container carries command/entryPoint: {stored.get('command')!r} {stored.get('entryPoint')!r}")

    services: list[str] = []
    ctx.on_cleanup(lambda: _stop_all(ctx, ecs, name, services), holds_earlier=True)
    vpc_cfg = {"awsvpcConfiguration": {"subnets": list(net.subnet_ids)[:2], "securityGroups": [sg],
                                       "assignPublicIp": "ENABLED"}}
    started = ecs.run_task(cluster=name, taskDefinition=td_arn, launchType="FARGATE", count=1,
                           networkConfiguration=vpc_cfg)
    assert started["failures"] == [] and len(started["tasks"]) == 1, f"RunTask answered {started['failures']!r}"
    task_arn = started["tasks"][0]["taskArn"]
    assert task_arn.startswith(f"arn:aws:ecs:{ctx.region}:{ctx.account}:task/{name}/"), (
        f"RunTask returned a task ARN of unexpected shape: {task_arn!r}")

    task = _wait(ctx, lambda: _healthy(ecs, name, task_arn), "the task to report HEALTHY", _TASK_BUDGET_S)
    web = task["containers"][0]
    assert web["imageDigest"] == digest, (
        f"the container ran image digest {web.get('imageDigest')!r}, not the pushed {digest!r}")
    ecs.stop_task(cluster=name, task=task_arn)

    ecs.create_service(
        cluster=name, serviceName=name, taskDefinition=td_arn, desiredCount=1, launchType="FARGATE",
        deploymentConfiguration={"deploymentCircuitBreaker": {"enable": True, "rollback": False}},
        networkConfiguration=vpc_cfg, tags=[{"key": "sim2real", "value": CHECK}])
    services.append(name)

    def settled():
        dep = ecs.describe_services(cluster=name, services=[name])["services"][0]["deployments"][0]
        assert dep.get("rolloutState") != "FAILED", f"the service rollout failed: {dep!r}"
        return dep if dep.get("rolloutState") == "COMPLETED" else None

    dep = _wait(ctx, settled, "the service rollout to complete", _TASK_BUDGET_S)
    assert (dep["runningCount"], dep["failedTasks"]) == (1, 0), (
        f"completed deployment had runningCount/failedTasks {(dep['runningCount'], dep['failedTasks'])!r}")
    live = ecs.list_tasks(cluster=name, serviceName=name)["taskArns"]
    assert len(live) == 1, f"the service lists {len(live)} running tasks"
    assert _healthy(ecs, name, live[0]) is not None, "the service's task is not RUNNING and HEALTHY"
    stopped = ecs.list_tasks(cluster=name, serviceName=name, desiredStatus="STOPPED")["taskArns"]
    reasons = [t.get("stoppedReason") for t in ecs.describe_tasks(cluster=name, tasks=stopped)["tasks"]] if stopped else []
    assert "Task failed container health checks" not in reasons, f"a service task was stopped as unhealthy: {reasons!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
