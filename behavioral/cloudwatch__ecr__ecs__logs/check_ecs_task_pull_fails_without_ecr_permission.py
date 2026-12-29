"""ecs-task-pull-fails-without-ecr-permission."""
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

CHECK = "ecs-task-pull-fails-without-ecr-permission"
GROUP = "permission-boundary"
SERVICES = ["cloudwatch", "ecr", "ecs", "logs"]


# The local docker daemon pulls the base image (busybox from ECR Public) itself; every
# ECR, ECS and CloudWatch Logs call goes to the target.
@tags("axis:rejection", "cap:c3", "cap:c4", "cap:c7", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """An execution role with ecr:GetAuthorizationToken but without
    BatchGetImage/GetDownloadUrlForLayer leaves the task STOPPED with a CannotPullContainerError
    reason and no exit code, while a fully permitted role's task reaches RUNNING."""
    net = ctx.network()
    subnet_id, sg_id = net.subnet_ids[0], net.security_group_id
    image = _push_test_image(ctx, ctx.unique_name("sim2real-ecrimg-"), tag="v1")
    cluster_arn = _create_cluster(ctx, ctx.unique_name("sim2real-cluster-"))

    good_role_arn = _create_execution_role(ctx, ctx.unique_name("sim2real-goodrole-"), ecr_scope="full")
    bad_role_arn = _create_execution_role(ctx, ctx.unique_name("sim2real-badrole-"), ecr_scope="auth_only")

    good_taskdef = _register_task_def(
        ctx, ctx.unique_name("sim2real-taskdef-good-"), image["uri"], good_role_arn, command=["sh", "-c", "sleep 60"]
    )
    bad_taskdef = _register_task_def(
        ctx, ctx.unique_name("sim2real-taskdef-bad-"), image["uri"], bad_role_arn, command=["sh", "-c", "sleep 60"]
    )

    good_task_arn = _run_task(ctx, cluster_arn, good_taskdef, subnet_id, sg_id)
    good_task = _wait_task(ctx, cluster_arn, good_task_arn, {"RUNNING", "STOPPED"}, timeout_s=240)
    assert good_task["lastStatus"] == "RUNNING", f"control task did not reach RUNNING: {good_task.get('stoppedReason')}"

    bad_task_arn = _run_task(ctx, cluster_arn, bad_taskdef, subnet_id, sg_id)
    bad_task = _wait_task(ctx, cluster_arn, bad_task_arn, {"RUNNING", "STOPPED"}, timeout_s=300)
    assert bad_task["lastStatus"] == "STOPPED", (
        f"task using a role without ecr:BatchGetImage unexpectedly reached "
        f"{bad_task['lastStatus']!r}; the image pull should have been denied"
    )
    stopped_reason = bad_task.get("stoppedReason", "")
    assert stopped_reason.startswith("CannotPullContainerError"), (
        f"a role with ecr:GetAuthorizationToken but no ecr:BatchGetImage/GetDownloadUrlForLayer "
        f"authenticates fine, so the failure must be the pull itself, not the earlier auth phase; "
        f"got: {stopped_reason!r}"
    )
    assert "ResourceInitializationError" not in stopped_reason, (
        f"the role authenticated to ECR successfully, so this must not be misreported as a "
        f"resource-initialization (auth) failure; got: {stopped_reason!r}"
    )
    assert bad_task["containers"][0].get("exitCode") is None, (
        f"the container must never have started when the image pull was denied: {bad_task['containers'][0]!r}"
    )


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
    ecr.create_repository(
        repositoryName=repo_name,
        imageTagMutability="MUTABLE",
        tags=[{"Key": "sim2real:managed", "Value": "true"}, {"Key": "sim2real:check", "Value": CHECK}],
    )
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


def _create_execution_role(ctx, name: str, ecr_scope: str) -> str:
    """ecr_scope: 'full' grants the pull permissions in addition to auth; 'auth_only'
    grants only ecr:GetAuthorizationToken (can log in to the registry, cannot fetch layers/images)."""
    iam = ctx.client("iam")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real:managed", "Value": "true"}, {"Key": "sim2real:check", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))

    if ecr_scope == "full":
        actions = [
            "ecr:GetAuthorizationToken",
            "ecr:BatchCheckLayerAvailability",
            "ecr:GetDownloadUrlForLayer",
            "ecr:BatchGetImage",
        ]
    elif ecr_scope == "auth_only":
        actions = ["ecr:GetAuthorizationToken"]
    else:
        raise ValueError(ecr_scope)
    iam.put_role_policy(
        RoleName=name,
        PolicyName="inline-exec-policy",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}),
    )
    _wait_role_policy_readable(iam, name, "inline-exec-policy")
    return role["Arn"]


def _wait_role_policy_readable(iam, role_name: str, policy_name: str, timeout_s: float = 60.0, interval_s: float = 2.0) -> None:
    """IAM writes are eventually consistent: poll the inline policy back rather than
    trusting a flat sleep to have outlasted propagation."""
    deadline = time.monotonic() + timeout_s
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        try:
            iam.get_role_policy(RoleName=role_name, PolicyName=policy_name)
            return
        except Exception as exc:  # noqa: BLE001 - retry until readable or timeout
            last_exc = exc
            time.sleep(interval_s)
    raise AssertionError(
        f"inline policy {policy_name!r} on role {role_name!r} never became readable within {timeout_s}s: {last_exc}"
    )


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
    cluster = ecs.create_cluster(
        clusterName=name,
        tags=[{"key": "sim2real:managed", "value": "true"}, {"key": "sim2real:check", "value": CHECK}],
    )["cluster"]
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=name))
    return cluster["clusterArn"]


def _register_task_def(ctx, family: str, image_uri: str, exec_role_arn: str, command: list[str]) -> str:
    ecs = ctx.client("ecs")
    container: dict[str, Any] = {"name": "app", "image": image_uri, "essential": True, "command": command}
    resp = ecs.register_task_definition(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        executionRoleArn=exec_role_arn,
        containerDefinitions=[container],
        tags=[{"key": "sim2real:managed", "value": "true"}, {"key": "sim2real:check", "value": CHECK}],
    )["taskDefinition"]
    ctx.on_cleanup(lambda: _retire_task_definition(ecs, resp["taskDefinitionArn"]))
    return resp["taskDefinitionArn"]


def _run_task(ctx, cluster_arn: str, task_def_arn: str, subnet_id: str, sg_id: str) -> str:
    from botocore.exceptions import ClientError

    ecs = ctx.client("ecs")
    last_err: Any = None
    deadline = time.monotonic() + 90
    while True:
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
        except ClientError as exc:
            # A just-created execution role's trust policy can lag ECS's own view of it by a
            # few seconds (IAM eventual consistency): retry while that specific error persists,
            # bounded by a deadline, rather than treating it as a genuine permission gap.
            code = exc.response.get("Error", {}).get("Code", "")
            msg = str(exc)
            if code == "ClientException" and "unable to assume the role" in msg.lower() and time.monotonic() < deadline:
                last_err = msg
                time.sleep(5)
                continue
            raise
        failures = resp.get("failures", [])
        if failures:
            last_err = failures[0]
            if time.monotonic() < deadline:
                time.sleep(3)
                continue
            raise AssertionError(f"run_task failed repeatedly: {last_err}")
        task_arn = resp["tasks"][0]["taskArn"]
        ctx.on_cleanup(lambda t=task_arn: ecs.stop_task(cluster=cluster_arn, task=t, reason="test cleanup"))
        return task_arn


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


def _retire_task_definition(ecs, task_definition: str) -> None:
    """Deregister a task definition revision, then delete it: a deregistered revision stays
    INACTIVE until DeleteTaskDefinitions removes it. An already-deleted revision is fine; any
    other failure raises."""
    from botocore.exceptions import ClientError

    try:
        described = ecs.describe_task_definition(taskDefinition=task_definition)["taskDefinition"]
    except ClientError as exc:
        if "Unable to describe task definition" in exc.response["Error"].get("Message", ""):
            return
        raise
    arn = described["taskDefinitionArn"]
    if described["status"] == "DELETE_IN_PROGRESS":
        return
    if described["status"] == "ACTIVE":
        ecs.deregister_task_definition(taskDefinition=arn)
    failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
    if failures:
        raise RuntimeError(f"task definition {arn} teardown failed: {failures}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
