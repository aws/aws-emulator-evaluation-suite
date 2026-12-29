"""definition-command-replaces-built-image-cmd-and-keeps-its-entrypoint."""
from __future__ import annotations

import gzip
import hashlib
import json
import shutil
import subprocess
import tarfile
import tempfile
import time
import uuid
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "definition-command-replaces-built-image-cmd-and-keeps-its-entrypoint"
GROUP = "task-program"
SERVICES = ["ecs"]

# Amazon Linux 2023, published by AWS on ECR Public, pinned by its index digest.
_AL2023 = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
           "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda")
_STOP_WAIT_S = 480
_LOG_WAIT_S = 120
_CHUNK = 5 * 1024 * 1024
_PREFIX = "args"

# The ENTRYPOINT reports each argument it receives; CMD supplies the image's default arguments.
_SCRIPT = """#!/bin/sh
printf 'argc %s\\n' "$#"
for word in "$@"; do
  printf 'arg <%s>\\n' "$word"
done
"""

_DOCKERFILE = f"""FROM {_AL2023}
COPY list-args.sh /usr/local/bin/list-args.sh
ENTRYPOINT ["/bin/sh", "/usr/local/bin/list-args.sh"]
CMD ["image-default", "second default"]
"""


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


def _until(ctx, probe, what: str, cap_s: float):
    """Return probe()'s first truthy answer, reading first and backing off from 1 s."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(5.0, min(cap_s, left - 30))
    end = time.monotonic() + limit
    pause = 1.0
    while True:
        answer = probe()
        if answer:
            return answer
        if time.monotonic() >= end:
            raise AssertionError(f"gave up after {limit:.0f}s waiting for {what}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _run_docker(ctx, *argv: str) -> None:
    done = subprocess.run(["docker", *argv], env=ctx.subprocess_env(), capture_output=True,
                          text=True, timeout=900)
    assert done.returncode == 0, (
        f"docker {argv[0]} failed with rc {done.returncode}: {done.stderr[-500:]!r}")


def _send_blob(ecr, repo: str, blob: bytes) -> str:
    """Store one blob in the repository through the layer upload API; returns its digest."""
    digest = f"sha256:{hashlib.sha256(blob).hexdigest()}"
    known = ecr.batch_check_layer_availability(repositoryName=repo, layerDigests=[digest])["layers"]
    if known and known[0].get("layerAvailability") == "AVAILABLE":
        return digest
    upload_id = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    offset = 0
    while offset < len(blob):
        part = blob[offset:offset + _CHUNK]
        ecr.upload_layer_part(repositoryName=repo, uploadId=upload_id, layerPartBlob=part,
                              partFirstByte=offset, partLastByte=offset + len(part) - 1)
        offset += len(part)
    stored = ecr.complete_layer_upload(repositoryName=repo, uploadId=upload_id,
                                       layerDigests=[digest])["layerDigest"]
    assert stored == digest, f"CompleteLayerUpload stored {stored!r} for a blob hashed {digest!r}"
    return digest


def _publish(ecr, repo: str, archive: Path) -> str:
    """Push the image in a `docker save` archive as a Docker schema 2 manifest."""
    layer_type = "application/vnd.docker.image.rootfs.diff.tar.gzip"
    with tarfile.open(archive) as tar:
        index = json.load(tar.extractfile("manifest.json"))
        assert len(index) == 1, f"the archive holds {len(index)} images, expected 1"
        config = tar.extractfile(index[0]["Config"]).read()
        layers = []
        for member in index[0]["Layers"]:
            packed = gzip.compress(tar.extractfile(member).read(), mtime=0)
            layers.append({"mediaType": layer_type, "size": len(packed),
                           "digest": _send_blob(ecr, repo, packed)})
    manifest_type = "application/vnd.docker.distribution.manifest.v2+json"
    body = {"schemaVersion": 2, "mediaType": manifest_type, "layers": layers,
            "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                       "size": len(config), "digest": _send_blob(ecr, repo, config)}}
    image = ecr.put_image(repositoryName=repo, imageTag="program", imageManifest=json.dumps(body),
                          imageManifestMediaType=manifest_type)["image"]
    return image["imageId"]["imageDigest"]


def _drop_group(ec2, group_id: str) -> None:
    """Delete the security group, waiting out the task ENI that still holds it; bounded."""
    pause = 2.0
    for attempt in range(1, 11):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 10:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 40.0)


def _halt_tasks(ctx, ecs, cluster: str, started: list[str]) -> None:
    """Stop every task this check started and wait until each one reads STOPPED."""
    if not started:
        return
    for arn in started:
        ecs.stop_task(cluster=cluster, task=arn)

    def all_stopped():
        tasks = ecs.describe_tasks(cluster=cluster, tasks=started)["tasks"]
        return len(tasks) == len(started) and all(t["lastStatus"] == "STOPPED" for t in tasks)

    _until(ctx, all_stopped, "the started tasks to stop", 600)


def _drop_log_group(logs, name: str) -> None:
    """Delete the log group until three reads in a row find it absent; bounded."""
    absent, end = 0, time.monotonic() + 120
    while absent < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > end:
                raise AssertionError(f"log group {name!r} kept coming back after deletes")
            time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """A container definition's command replaces a built image's CMD word for word, spaces kept, and
    still runs under the image's ENTRYPOINT; a sibling with no command gets the image's CMD.
    """
    require_tools("docker")
    ecr, ecs, ec2 = ctx.client("ecr"), ctx.client("ecs"), ctx.client("ec2")
    iam, logs = ctx.client("iam"), ctx.client("logs")
    net = ctx.network()
    name = ctx.unique_name("sim2real-ecscmd-")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]
    word = uuid.uuid4().hex
    command = ["from-definition", word, "two words"]

    group_name = f"/sim2real/{name}"
    logs.create_log_group(logGroupName=group_name, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_log_group(logs, group_name))

    repo = ecr.create_repository(repositoryName=name, tags=tag_list)["repository"]
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=name, force=True),
                             "RepositoryNotFoundException"))

    # The execution role exists before the build, so it has propagated by the time Fargate pulls.
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "ecs-tasks.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag_list)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group_name}:*"
    iam.put_role_policy(RoleName=name, PolicyName="pull-and-log", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
            {"Effect": "Allow", "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
             "Resource": repo["repositoryArn"]},
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": group_arn}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name,
                                                            PolicyName="pull-and-log"),
                             "NoSuchEntity"))

    build_dir = Path(tempfile.mkdtemp(prefix="sim2real-ecscmd-"))
    ctx.on_cleanup(lambda: shutil.rmtree(build_dir))
    (build_dir / "Dockerfile").write_text(_DOCKERFILE)
    (build_dir / "list-args.sh").write_text(_SCRIPT)
    local_ref = f"{name}:build"
    _run_docker(ctx, "build", "--platform", "linux/amd64", "--tag", local_ref, str(build_dir))
    ctx.on_cleanup(lambda: _run_docker(ctx, "image", "rm", "--force", local_ref))
    _run_docker(ctx, "save", "--output", str(build_dir / "image.tar"), local_ref)
    digest = _publish(ecr, name, build_dir / "image.tar")
    assert digest.startswith("sha256:") and len(digest) == 71, f"PutImage digest was {digest!r}"

    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real task without inbound rules", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag_list}])["GroupId"]
    ctx.on_cleanup(lambda gid=sg_id: _drop_group(ec2, gid))

    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=name), "ClusterNotFoundException"))

    image = f"{repo['repositoryUri']}@{digest}"
    log_config = {"logDriver": "awslogs", "options": {
        "awslogs-group": group_name, "awslogs-region": ctx.region,
        "awslogs-stream-prefix": _PREFIX}}
    td_arn = ecs.register_task_definition(
        family=name, requiresCompatibilities=["FARGATE"], networkMode="awsvpc", cpu="256",
        memory="512", executionRoleArn=role_arn, tags=[{"key": "sim2real", "value": CHECK}],
        containerDefinitions=[
            {"name": "defaults", "image": image, "essential": False,
             "logConfiguration": log_config},
            # Starts once the sibling has exited, so its exit cannot cut the sibling short.
            {"name": "custom", "image": image, "essential": True, "command": command,
             "logConfiguration": log_config,
             "dependsOn": [{"containerName": "defaults", "condition": "COMPLETE"}]},
        ],
    )["taskDefinition"]["taskDefinitionArn"]

    def retire(arn=td_arn):
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(retire)
    stored = {c["name"]: c for c in
              ecs.describe_task_definition(taskDefinition=td_arn)["taskDefinition"]["containerDefinitions"]}
    assert stored["custom"].get("command") == command, (
        f"the definition stored command {stored['custom'].get('command')!r}, sent {command!r}")
    assert "entryPoint" not in stored["custom"], (
        f"the definition stored entryPoint {stored['custom'].get('entryPoint')!r} though none was sent")

    started: list[str] = []
    ctx.on_cleanup(lambda: _halt_tasks(ctx, ecs, name, started))
    answer = ecs.run_task(
        cluster=name, taskDefinition=td_arn, launchType="FARGATE", count=1,
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": list(net.subnet_ids)[:2], "securityGroups": [sg_id],
            "assignPublicIp": "ENABLED"}})
    started.extend(t["taskArn"] for t in answer["tasks"])
    assert answer["failures"] == [] and len(started) == 1, (
        f"RunTask placed {len(started)} task(s) with failures {answer['failures']!r}")
    task_arn = started[0]
    task_id = task_arn.rsplit("/", 1)[-1]

    def stopped():
        task = ecs.describe_tasks(cluster=name, tasks=[task_arn])["tasks"][0]
        return task if task["lastStatus"] == "STOPPED" else None

    task = _until(ctx, stopped, "the task to stop", _STOP_WAIT_S)
    containers = {c["name"]: c for c in task["containers"]}
    exits = {n: c.get("exitCode") for n, c in sorted(containers.items())}
    assert exits == {"custom": 0, "defaults": 0}, f"the containers exited {exits!r}"

    def output_of(container: str, expected: set[str]):
        stream = f"{_PREFIX}/{container}/{task_id}"

        def read():
            try:
                events = logs.get_log_events(logGroupName=group_name, logStreamName=stream,
                                             startFromHead=True)["events"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return None
                raise
            lines = {e["message"] for e in events}
            return lines if expected <= lines else None

        return _until(ctx, read, f"the output in stream {stream!r}", _LOG_WAIT_S)

    image_args = {"argc 2", "arg <image-default>", "arg <second default>"}
    seen = output_of("defaults", image_args)
    assert seen == image_args, f"with no command the program printed {sorted(seen)!r}"

    given_args = {"argc 3", "arg <from-definition>", f"arg <{word}>", "arg <two words>"}
    seen = output_of("custom", given_args)
    assert seen == given_args, (
        f"with command {command!r} the program printed {sorted(seen)!r}, "
        f"expected {sorted(given_args)!r} and none of the image's CMD")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
