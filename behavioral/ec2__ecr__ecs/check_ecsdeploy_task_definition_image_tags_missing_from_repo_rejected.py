"""ecsdeploy-task-definition-image-tags-missing-from-repo-rejected."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsdeploy-task-definition-image-tags-missing-from-repo-rejected"
GROUP = "negative-boundary"
SERVICES = ["ecr", "ecs"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ECS accepts a task definition whose container images do not exist; ECR then refuses each
    tag those images derive to, by DescribeImages and BatchGetImage, until it is pushed.
    """
    ecr, ecs = ctx.client("ecr"), ctx.client("ecs")
    repo = _repo(ctx, ecr)
    td = _task_def(ctx, ecs, repo["repositoryUri"], _exec_role(ctx), _log_group(ctx))
    described = ecs.describe_task_definition(taskDefinition=td["taskDefinitionArn"])["taskDefinition"]
    assert described["status"] == "ACTIVE", (
        f"registration must succeed with absent images; got {described['status']!r}")

    images = [c["image"] for c in described["containerDefinitions"]]
    assert len(images) == 2, f"the definition carries two containers; got {images!r}"
    repos = {i.split("/", 1)[1].rsplit(":", 1)[0] for i in images}
    assert repos == {repo["repositoryName"]}, (
        f"both images must resolve to {repo['repositoryName']!r}; derived {sorted(repos)!r}")
    wanted = sorted(i.rsplit(":", 1)[1] for i in images)
    assert wanted == ["1.0", "fluent-bit-latest"], f"derived tags {wanted!r}"
    name = repo["repositoryName"]

    for tag in wanted:
        got_err = _error(lambda t=tag: ecr.describe_images(repositoryName=name,
                                                            imageIds=[{"imageTag": t}]))
        want_err = ("ImageNotFoundException",
                    f"The image with imageId {{imageDigest:'null', imageTag:'{tag}'}} does not "
                    f"exist within the repository with name '{name}' in the registry with id "
                    f"'{ctx.account}'")
        assert got_err == want_err, (
            f"DescribeImages for the absent tag {tag!r} must be refused; got {got_err!r}")
    got = ecr.batch_get_image(repositoryName=name, imageIds=[{"imageTag": t} for t in wanted])
    assert got["images"] == [], f"BatchGetImage must return no image; got {got['images']!r}"
    failures = sorted((f["imageId"].get("imageTag"), f["failureCode"]) for f in got["failures"])
    assert failures == [(t, "ImageNotFound") for t in wanted], (
        f"each absent tag must be a per-id ImageNotFound failure, not a raise; got {failures!r}")

    # Positive control: push ONE of the two tags. It must resolve; the other must still fail.
    digest = _push_image(ecr, name, "1.0")
    found = ecr.describe_images(repositoryName=name, imageIds=[{"imageTag": "1.0"}])["imageDetails"]
    assert [d["imageDigest"] for d in found] == [digest], (
        f"the pushed tag must resolve to the manifest digest {digest!r}; got {found!r}")
    got = ecr.batch_get_image(repositoryName=name, imageIds=[{"imageTag": t} for t in wanted])
    assert [i["imageId"]["imageDigest"] for i in got["images"]] == [digest], (
        f"BatchGetImage must now return the pushed image only; got {got['images']!r}")
    failures = [(f["imageId"].get("imageTag"), f["failureCode"]) for f in got["failures"]]
    assert failures == [("fluent-bit-latest", "ImageNotFound")], (
        f"the router's tag was never pushed and must still fail; got {failures!r}")


# ===== helpers =====
def _error(fn) -> tuple:
    """(code, message) of the AWS error fn() raises. RAISES when the call succeeds: real AWS
    rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _teardown(fn, *, timeout_s: float = 600.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining; raise everything
    else, including a retryable code that never drained within the budget (references/
    cleanup-and-leaks.md#a-failed-delete-raises)."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "DeleteConflict", "ClusterContainsServicesException",
                                 "ClusterContainsTasksException", "UpdateInProgressException")
            if not retryable or time.monotonic() > deadline:
                raise
        time.sleep(10.0)


def _repo(ctx, ecr) -> dict:
    """An ECR repository with no scan on push and AES256 encryption."""
    name = ctx.unique_name("sim2real-ecsdeploy-repo-")
    repo = ecr.create_repository(
        repositoryName=name, imageScanningConfiguration={"scanOnPush": False},
        encryptionConfiguration={"encryptionType": "AES256"},
        tags=[{"Key": "sim2real", "Value": "ecsdeploy"}])["repository"]
    ctx.on_cleanup(lambda: _teardown(lambda: ecr.delete_repository(repositoryName=name, force=True)))
    return repo


def _exec_role(ctx) -> str:
    """The task execution role: trusted by ecs-tasks, with the managed execution policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ecsdeploy-exec-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "ecsdeploy"}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _teardown(lambda: iam.delete_role(RoleName=name)))
    policy = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(lambda: _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy)))
    return arn


def _log_group(ctx) -> str:
    logs = ctx.client("logs")
    name = ctx.unique_name("/sim2real/ecsdeploy-")
    logs.create_log_group(logGroupName=name)
    ctx.on_cleanup(lambda: _teardown(lambda: logs.delete_log_group(logGroupName=name)))
    return name


def _containers(ctx, uri: str, log_group: str) -> list[dict]:
    """The task's two containers: a non-essential Fluent Bit router, then the service."""
    return [
        {"name": "log-router", "image": f"{uri}:fluent-bit-latest", "cpu": 256,
         "memoryReservation": 512, "essential": False,
         "firelensConfiguration": {"type": "fluentbit"},
         "logConfiguration": {"logDriver": "awslogs", "options": {
             "awslogs-group": log_group, "awslogs-region": ctx.region,
             "awslogs-stream-prefix": "log-router"}}},
        {"name": "service", "image": f"{uri}:1.0", "cpu": 1792, "memory": 4096,
         "essential": True, "portMappings": [{"containerPort": 8443, "protocol": "tcp"}],
         "logConfiguration": {"logDriver": "awsfirelens"}},
    ]


def _task_def(ctx, ecs, uri: str, exec_role: str, log_group: str) -> dict:
    """Register the Fargate task definition; deregister + delete on cleanup."""
    family = ctx.unique_name("sim2real-ecsdeploy-td-")
    td = ecs.register_task_definition(
        family=family, cpu="2048", memory="4096", networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], executionRoleArn=exec_role,
        ephemeralStorage={"sizeInGiB": 40}, containerDefinitions=_containers(ctx, uri, log_group),
    )["taskDefinition"]
    _register_td_cleanup(ctx, ecs, td["taskDefinitionArn"])
    return td


def _register_td_cleanup(ctx, ecs, arn: str) -> None:
    def _drop() -> None:
        _teardown(lambda: ecs.deregister_task_definition(taskDefinition=arn))
        _teardown(lambda: ecs.delete_task_definitions(taskDefinitions=[arn]))
    ctx.on_cleanup(_drop)


def _push_image(ecr, repo: str, tag: str) -> str:
    """Push a one-layer image through the registry API (no docker); return the manifest digest."""
    raw_buf = io.BytesIO()
    with tarfile.open(fileobj=raw_buf, mode="w") as tf:
        data = b"sim2real ecsdeploy\n"
        info = tarfile.TarInfo("sim2real.txt")
        info.size, info.mtime = len(data), 0
        tf.addfile(info, io.BytesIO(data))
    raw = raw_buf.getvalue()
    layer = gzip.compress(raw, mtime=0)
    layer_digest = _upload_blob(ecr, repo, layer)
    config = json.dumps({"architecture": "amd64", "os": "linux", "rootfs": {
        "type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(raw).hexdigest()]}},
        separators=(",", ":")).encode()
    config_digest = _upload_blob(ecr, repo, config)
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                   "size": len(config), "digest": config_digest},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "size": len(layer), "digest": layer_digest}]}, separators=(",", ":"))
    ecr.put_image(repositoryName=repo, imageManifest=manifest, imageTag=tag)
    return "sha256:" + hashlib.sha256(manifest.encode()).hexdigest()


def _upload_blob(ecr, repo: str, blob: bytes) -> str:
    upload = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
    ecr.upload_layer_part(repositoryName=repo, uploadId=upload, partFirstByte=0,
                          partLastByte=len(blob) - 1, layerPartBlob=blob)
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    ecr.complete_layer_upload(repositoryName=repo, uploadId=upload, layerDigests=[digest])
    return digest


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
