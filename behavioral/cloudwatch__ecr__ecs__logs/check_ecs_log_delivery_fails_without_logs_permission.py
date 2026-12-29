"""ecs-log-delivery-fails-without-logs-permission."""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import subprocess
import tarfile
import tempfile
import time
from typing import Any

from behavioral_harness import tags
from fidelity_tests_runner import require_tools
from botocore.exceptions import ClientError

CHECK = "ecs-log-delivery-fails-without-logs-permission"
GROUP = "permission-boundary"
SERVICES = ["cloudwatch", "ecr", "ecs", "logs"]

_MANAGED_TAG_ECS = [{"key": "sim2real:managed", "value": "true"}]
_MANAGED_TAG_UPPER = [{"Key": "sim2real:managed", "Value": "true"}]
_MANAGED_TAG_MAP = {"sim2real:managed": "true"}


# The local docker daemon pulls the base image (busybox from ECR Public) itself; every
# ECR, ECS and CloudWatch Logs call goes to the target.
@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """An execution role lacking logs:CreateLogStream/PutLogEvents fails the awslogs driver: the
    task never runs and no stream is created, while a role with logs permissions runs and delivers;
    granting the missing permission and rerunning the same task then delivers too."""
    net = ctx.network()
    subnet_id, sg_id = net.subnet_ids[0], net.security_group_id
    image = _push_test_image(ctx, ctx.unique_name("sim2real-ecrimg-"), tag="v1")
    cluster_arn = _create_cluster(ctx, ctx.unique_name("sim2real-cluster-"))

    # Cleanup runs LIFO: register the drain BEFORE anything registered after it (log group,
    # roles, task defs) so it fires AFTER those but BEFORE the cluster delete registered just
    # above -- DeleteCluster fails while a task is still STOPPING, which leaves the cluster behind.
    task_arns: list[str] = []

    def _drain_tasks() -> None:
        ecs = ctx.client("ecs")
        for t in task_arns:
            try:
                ecs.stop_task(cluster=cluster_arn, task=t, reason="test cleanup")
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ClusterNotFoundException":
                    raise
        deadline = time.monotonic() + 20
        while task_arns and time.monotonic() < deadline:
            resp = ecs.describe_tasks(cluster=cluster_arn, tasks=task_arns)
            if all(t.get("lastStatus") == "STOPPED" for t in resp.get("tasks", [])):
                return
            time.sleep(2)

    ctx.on_cleanup(_drain_tasks)

    log_group = ctx.unique_name("/sim2real/ecs-logs-perm-")
    logs = ctx.client("logs")
    logs.create_log_group(logGroupName=log_group, tags=_MANAGED_TAG_MAP)
    ctx.on_cleanup(lambda: logs.delete_log_group(logGroupName=log_group))

    good_role_name = ctx.unique_name("sim2real-goodrole-")
    bad_role_name = ctx.unique_name("sim2real-badrole-")
    good_role_arn = _create_execution_role(ctx, good_role_name, allow_logs=True)
    bad_role_arn = _create_execution_role(ctx, bad_role_name, allow_logs=False)

    good_taskdef = _register_task_def(
        ctx, ctx.unique_name("sim2real-taskdef-good-"), image["uri"], good_role_arn, log_group, "good"
    )
    bad_taskdef = _register_task_def(
        ctx, ctx.unique_name("sim2real-taskdef-bad-"), image["uri"], bad_role_arn, log_group, "bad"
    )

    good_task_arn = _run_task(ctx, cluster_arn, good_taskdef, subnet_id, sg_id)
    task_arns.append(good_task_arn)
    good_task = _wait_task(ctx, cluster_arn, good_task_arn, {"RUNNING", "STOPPED"}, timeout_s=240)
    assert good_task["lastStatus"] == "RUNNING", f"control task did not reach RUNNING: {good_task.get('stoppedReason')}"
    good_task_id = good_task_arn.split("/")[-1]
    good_stream = _poll_until(
        lambda: _find_stream(ctx, log_group, f"ecs/good/{good_task_id}"),
        lambda s: s is not None,
        timeout_s=90,
    )
    assert good_stream is not None

    bad_task_arn = _run_task(ctx, cluster_arn, bad_taskdef, subnet_id, sg_id)
    task_arns.append(bad_task_arn)
    bad_task = _wait_task(ctx, cluster_arn, bad_task_arn, {"RUNNING", "STOPPED"}, timeout_s=300)
    assert bad_task["lastStatus"] == "STOPPED", (
        f"task using a role without logs:CreateLogStream unexpectedly reached "
        f"{bad_task['lastStatus']!r}; awslogs driver initialization should have been denied"
    )
    stopped_reason = bad_task.get("stoppedReason", "")
    assert stopped_reason.startswith("ResourceInitializationError"), stopped_reason

    bad_task_id = bad_task_arn.split("/")[-1]
    bad_stream = _find_stream(ctx, log_group, f"ecs/bad/{bad_task_id}")
    assert bad_stream is None, f"no log stream should exist for the denied task, found {bad_stream!r}"

    # restore: grant the previously denied role the missing permission and prove the
    # identical task definition, relaunched with the now-fixed role, delivers logs too
    _grant_logs_permission(ctx, bad_role_name)
    restored_task_arn = _run_task(ctx, cluster_arn, bad_taskdef, subnet_id, sg_id)
    task_arns.append(restored_task_arn)
    restored_task = _wait_task(ctx, cluster_arn, restored_task_arn, {"RUNNING", "STOPPED"}, timeout_s=240)
    assert restored_task["lastStatus"] == "RUNNING", (
        f"task using the now-fixed role did not reach RUNNING: {restored_task.get('stoppedReason')}"
    )
    restored_task_id = restored_task_arn.split("/")[-1]
    restored_stream = _poll_until(
        lambda: _find_stream(ctx, log_group, f"ecs/bad/{restored_task_id}"),
        lambda s: s is not None,
        timeout_s=90,
    )
    assert restored_stream is not None, "log stream should appear once the role is granted logs permission"


# ===== helpers =====

def _poll_until(probe, predicate, timeout_s: float = 60, interval_s: float = 3):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    return last


def _find_stream(ctx, log_group: str, stream_name: str) -> dict[str, Any] | None:
    logs = ctx.client("logs")
    resp = logs.describe_log_streams(logGroupName=log_group, logStreamNamePrefix=stream_name)
    streams = resp.get("logStreams", [])
    return streams[0] if streams else None


_BASE_IMAGE = "public.ecr.aws/docker/library/busybox:latest"


def _public_base_image(ctx, image: str, platform: str = "linux/amd64") -> tuple[bytes, dict[str, bytes]]:
    """A public base image as an image manifest and its blobs. The local docker daemon pulls and
    saves the image; each layer is gzip-compressed (mtime 0), so the config's diff ids hold."""
    require_tools("docker")
    env = ctx.subprocess_env()
    # side-channel: the docker daemon pulls the public base image whose programs the check runs
    pull = ["docker", "pull", "--quiet", "--platform", platform, image]
    subprocess.run(pull, env=env, check=True, capture_output=True, timeout=600)
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "image.tar")
        save = ["docker", "save", "--output", path, image]
        subprocess.run(save, env=env, check=True, capture_output=True, timeout=600)
        with tarfile.open(path) as tar:
            entry = json.load(tar.extractfile("manifest.json"))[0]
            config = tar.extractfile(entry["Config"]).read()
            layers = []
            for name in entry["Layers"]:
                data = tar.extractfile(name).read()
                layers.append(data if data[:2] == b"\x1f\x8b" else gzip.compress(data, mtime=0))

    def _ref(media_type: str, data: bytes) -> dict:
        return {"mediaType": media_type, "size": len(data), "digest": "sha256:" + hashlib.sha256(data).hexdigest()}

    config_ref = _ref("application/vnd.docker.container.image.v1+json", config)
    layer_refs = [_ref("application/vnd.docker.image.rootfs.diff.tar.gzip", data) for data in layers]
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": config_ref,
        "layers": layer_refs,
    }
    blobs = {config_ref["digest"]: config, **{ref["digest"]: data for ref, data in zip(layer_refs, layers)}}
    return json.dumps(manifest).encode(), blobs


def _push_test_image(ctx, repo_name: str, tag: str = "latest") -> dict[str, str]:
    """Push a real, runnable busybox image into a private ECR repo using only the ECR
    layer-upload API (InitiateLayerUpload/UploadLayerPart/CompleteLayerUpload/PutImage), from
    blobs the local docker daemon pulled and saved."""
    ecr = ctx.client("ecr")
    ecr.create_repository(repositoryName=repo_name, imageTagMutability="MUTABLE", tags=_MANAGED_TAG_UPPER)
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=repo_name, force=True))
    repo_uri = ecr.describe_repositories(repositoryNames=[repo_name])["repositories"][0]["repositoryUri"]

    manifest_bytes, blobs = _public_base_image(ctx, _BASE_IMAGE)
    manifest = json.loads(manifest_bytes)
    accept = manifest["mediaType"]

    def _fetch_blob(digest: str) -> bytes:
        return blobs[digest]

    def _upload_blob(digest: str, data: bytes) -> None:
        avail = ecr.batch_check_layer_availability(repositoryName=repo_name, layerDigests=[digest])
        layers = avail.get("layers", [])
        if layers and layers[0].get("layerAvailability") == "AVAILABLE":
            return
        up = ecr.initiate_layer_upload(repositoryName=repo_name)
        ecr.upload_layer_part(
            repositoryName=repo_name,
            uploadId=up["uploadId"],
            partFirstByte=0,
            partLastByte=len(data) - 1,
            layerPartBlob=data,
        )
        ecr.complete_layer_upload(repositoryName=repo_name, uploadId=up["uploadId"], layerDigests=[digest])

    config_digest = manifest["config"]["digest"]
    _upload_blob(config_digest, _fetch_blob(config_digest))
    for layer in manifest["layers"]:
        _upload_blob(layer["digest"], _fetch_blob(layer["digest"]))

    put_resp = ecr.put_image(
        repositoryName=repo_name,
        imageManifest=manifest_bytes.decode(),
        imageTag=tag,
        imageManifestMediaType=manifest.get("mediaType", accept),
    )
    digest = put_resp["image"]["imageId"]["imageDigest"]
    dest = f"{repo_uri}:{tag}"
    return {"uri": dest, "repo_uri": repo_uri, "digest": digest}


def _create_execution_role(ctx, name: str, allow_logs: bool) -> str:
    iam = ctx.client("iam")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_MANAGED_TAG_UPPER
    )["Role"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))

    _put_exec_policy(ctx, name, allow_logs=allow_logs)
    return role["Arn"]


def _put_exec_policy(ctx, role_name: str, *, allow_logs: bool) -> None:
    iam = ctx.client("iam")
    statements = [
        {
            "Effect": "Allow",
            "Action": [
                "ecr:GetAuthorizationToken",
                "ecr:BatchCheckLayerAvailability",
                "ecr:GetDownloadUrlForLayer",
                "ecr:BatchGetImage",
            ],
            "Resource": "*",
        }
    ]
    if allow_logs:
        statements.append(
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"], "Resource": "*"}
        )
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="inline-exec-policy",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )


def _grant_logs_permission(ctx, role_name: str) -> None:
    """Rewrite the role's own inline policy to add the logs statement -- the restore leg of
    the negative: the identical role, now fixed, must make the identical task launch succeed."""
    _put_exec_policy(ctx, role_name, allow_logs=True)


def _delete_role(ctx, name: str) -> None:
    iam = ctx.client("iam")
    try:
        for pol in iam.list_role_policies(RoleName=name).get("PolicyNames", []):
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_cluster(ctx, name: str) -> str:
    ecs = ctx.client("ecs")
    cluster = ecs.create_cluster(clusterName=name, tags=_MANAGED_TAG_ECS)["cluster"]
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=name))
    return cluster["clusterArn"]


def _register_task_def(
    ctx, family: str, image_uri: str, exec_role_arn: str, log_group: str, container_name: str
) -> str:
    ecs = ctx.client("ecs")
    container: dict[str, Any] = {
        "name": container_name,
        "image": image_uri,
        "essential": True,
        "command": ["sh", "-c", "sleep 60"],
        "logConfiguration": {
            "logDriver": "awslogs",
            "options": {
                "awslogs-group": log_group,
                "awslogs-region": ctx.region,
                "awslogs-stream-prefix": "ecs",
            },
        },
    }
    resp = ecs.register_task_definition(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        executionRoleArn=exec_role_arn,
        containerDefinitions=[container],
        tags=_MANAGED_TAG_ECS,
    )["taskDefinition"]
    task_def_arn = resp["taskDefinitionArn"]

    def _cleanup_taskdef() -> None:
        ecs.deregister_task_definition(taskDefinition=task_def_arn)
        # deregister only marks INACTIVE; delete actually removes it from listings.
        failures = ecs.delete_task_definitions(taskDefinitions=[task_def_arn]).get("failures", [])
        if failures:
            raise RuntimeError(f"task definition {task_def_arn} teardown failed: {failures}")

    ctx.on_cleanup(_cleanup_taskdef)
    return task_def_arn


def _run_task(ctx, cluster_arn: str, task_def_arn: str, subnet_id: str, sg_id: str, timeout_s: float = 90.0) -> str:
    """A freshly created (or freshly re-policied) execution role is not always immediately
    assumable by ECS: RunTask can raise a ClientError outright or report a `failures` entry
    while IAM/STS propagation catches up. Retry the launch itself, bounded by timeout_s,
    rather than guessing a fixed propagation delay up front."""
    from botocore.exceptions import ClientError

    ecs = ctx.client("ecs")
    deadline = time.monotonic() + timeout_s
    last_err: Any = None
    while time.monotonic() < deadline:
        try:
            resp = ecs.run_task(
                cluster=cluster_arn,
                taskDefinition=task_def_arn,
                launchType="FARGATE",
                count=1,
                networkConfiguration={
                    "awsvpcConfiguration": {
                        "subnets": [subnet_id],
                        "securityGroups": [sg_id],
                        "assignPublicIp": "ENABLED",
                    }
                },
            )
        except ClientError as err:
            code = err.response["Error"]["Code"]
            message = err.response["Error"].get("Message", "")
            if code in ("InvalidParameterException", "ClientException") and "assume" in message.lower():
                last_err = message
                time.sleep(5)
                continue
            raise
        failures = resp.get("failures", [])
        if failures:
            last_err = failures[0]
            time.sleep(3)
            continue
        task_arn = resp["tasks"][0]["taskArn"]
        return task_arn
    raise AssertionError(f"run_task never succeeded within {timeout_s}s; last error: {last_err}")


def _wait_task(ctx, cluster_arn: str, task_arn: str, target_statuses: set[str], timeout_s: float = 180, interval_s: float = 5) -> dict[str, Any]:
    ecs = ctx.client("ecs")
    deadline = time.monotonic() + timeout_s
    last: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        resp = ecs.describe_tasks(cluster=cluster_arn, tasks=[task_arn])
        tasks = resp.get("tasks", [])
        if tasks:
            last = tasks[0]
            if last["lastStatus"] in target_statuses:
                return last
        time.sleep(interval_s)
    raise AssertionError(f"task never reached {target_statuses}; last={last}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
