"""sagemaker-training-job-writes-s3-model-artifact-positive."""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import subprocess
import tarfile
import tempfile
import time
import uuid
import urllib.error
import urllib.request
from io import BytesIO

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "sagemaker-training-job-writes-s3-model-artifact-positive"
GROUP = "data-flow"
SERVICES = ["s3", "sagemaker"]


# The local docker daemon pulls the base image (alpine from ECR Public) itself; its blobs
# go to the registry the target publishes, and every ECR, IAM, S3 and SageMaker call goes to
# the target.
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A completed training job writes model.tar.gz under OutputDataConfig.S3OutputPath,
    and the archive actually contains the file the container wrote to /opt/ml/model
    with its exact bytes -- not just an empty placeholder object."""
    bucket = _create_bucket(ctx)
    role_arn = _create_role(
        ctx,
        principals=["sagemaker.amazonaws.com"],
        statements=[
            _s3_statement(bucket, ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]),
            _logs_statement(),
            _ecr_statement(),
        ],
        prefix="write-output",
    )

    marker = f"sim2real-model-marker-{uuid.uuid4().hex}"
    s3 = ctx.client("s3")
    s3.put_object(Bucket=bucket, Key="train/input.txt", Body=marker.encode())

    job_name = ctx.unique_name("sim2real-sm-writeout-")
    output_prefix = "out"
    _create_training_job(
        ctx,
        job_name=job_name,
        role_arn=role_arn,
        bucket=bucket,
        input_prefix="train",
        output_prefix=output_prefix,
        command="cp /opt/ml/input/data/training/input.txt /opt/ml/model/model.txt",
    )

    desc = _poll_terminal(ctx, job_name, timeout_s=900)
    assert desc["TrainingJobStatus"] == "Completed", (
        f"training job should complete, got {desc['TrainingJobStatus']!r} "
        f"reason={desc.get('FailureReason')!r}"
    )

    # SageMaker always appends <job_name>/output/model.tar.gz to S3OutputPath itself.
    artifact_key = f"{output_prefix}/{job_name}/output/model.tar.gz"
    body = s3.get_object(Bucket=bucket, Key=artifact_key)["Body"].read()
    with tarfile.open(fileobj=BytesIO(body), mode="r:gz") as tar:
        member = tar.extractfile("model.txt")
        assert member is not None, "model.tar.gz did not contain the expected model.txt member"
        content = member.read().decode()
    assert content == marker, (
        f"model.tar.gz member content {content!r} did not match the S3-input-derived "
        f"marker {marker!r} written by the training container"
    )


# ===== helpers =====


def _create_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-sm-s3-")
    kwargs = {"Bucket": name}
    # S3 CreateBucket rejects an explicit LocationConstraint for us-east-1 itself; the check still
    # runs in ctx.region, this is not a region pin.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "write-s3-model-artifact"}]}
    )

    def _cleanup():
        paginator = s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=name):
            objs = page.get("Contents", [])
            if objs:
                s3.delete_objects(Bucket=name, Delete={"Objects": [{"Key": o["Key"]} for o in objs]})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_cleanup)
    return name


def _logs_statement() -> dict:
    return {
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
        "Resource": "*",
    }


def _ecr_statement() -> dict:
    # The training-job execution role (not the caller) is what SageMaker uses to pull
    # the TrainingImage, including hydrating the pull-through-cache mirror of the
    # public amazonlinux image used by these checks.
    return {
        "Effect": "Allow",
        "Action": [
            "ecr:GetAuthorizationToken",
            "ecr:BatchCheckLayerAvailability",
            "ecr:GetDownloadUrlForLayer",
            "ecr:BatchGetImage",
        ],
        "Resource": "*",
    }


def _s3_statement(bucket: str, actions: list) -> dict:
    return {
        "Effect": "Allow",
        "Action": actions,
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
    }


def _create_role(ctx, *, principals: list, statements: list, prefix: str) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name(f"sim2real-sm-{prefix}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principals}, "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "write-s3-model-artifact"}],
    )["Role"]["Arn"]
    if statements:
        iam.put_role_policy(
            RoleName=role_name,
            PolicyName="inline-access",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )

    def _cleanup():
        # A role created without statements has no inline policy to delete.
        try:
            iam.delete_role_policy(RoleName=role_name, PolicyName="inline-access")
        except ClientError as e:
            if e.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=role_name)

    ctx.on_cleanup(_cleanup)
    return role_arn


_MIRROR_PREFIX = "sim2real-xsvc-mirror"
_PUBLIC_REPO = "docker/library/alpine"
_PUBLIC_TAG = "3.19"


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


def _push_blob(ctx, proxy: str, repo_name: str, basic_token: str, digest: str, data: bytes) -> None:
    head_req = urllib.request.Request(
        f"{proxy}/v2/{repo_name}/blobs/{digest}",
        headers={"Authorization": f"Basic {basic_token}"},
        method="HEAD",
    )
    try:
        urllib.request.urlopen(head_req, timeout=30)
        return  # already present in the private repo
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise

    post_req = urllib.request.Request(
        f"{proxy}/v2/{repo_name}/blobs/uploads/",
        headers={"Authorization": f"Basic {basic_token}"},
        method="POST",
    )
    resp = urllib.request.urlopen(post_req, timeout=30)
    location = resp.headers.get("Location")
    location = proxy + location if location.startswith("/") else ctx.endpoint_url(location)
    sep = "&" if "?" in location else "?"
    put_req = urllib.request.Request(
        f"{location}{sep}digest={digest}",
        data=data,
        headers={"Authorization": f"Basic {basic_token}", "Content-Type": "application/octet-stream"},
        method="PUT",
    )
    urllib.request.urlopen(put_req, timeout=120)


def _ecr_training_image(ctx) -> str:
    """SageMaker validates -- synchronously, at CreateTrainingJob time -- that both
    the ECR repository AND the specific image tag already exist, so a pull-through
    cache rule alone (which only hydrates on a real container-runtime pull) isn't
    enough. Mirror a small public image (alpine, which still has /bin/sh) into a
    private ECR repo over the Docker Registry v2 HTTP API, from blobs the local docker
    daemon pulled and saved, so the tag is already present before the job starts."""
    ecr = ctx.client("ecr")
    repo_name = f"{_MIRROR_PREFIX}/alpine"

    try:
        ecr.create_repository(
            repositoryName=repo_name,
            tags=[{"Key": "sim2real", "Value": "write-s3-model-artifact"}],
        )
    except ClientError as e:
        if e.response["Error"]["Code"] != "RepositoryAlreadyExistsException":
            raise

    def _cleanup():
        # Another check sharing the mirror repository may have deleted it already.
        try:
            ecr.delete_repository(repositoryName=repo_name, force=True)
        except ClientError as e:
            if e.response["Error"]["Code"] != "RepositoryNotFoundException":
                raise

    ctx.on_cleanup(_cleanup)
    repo_uri = ecr.describe_repositories(repositoryNames=[repo_name])["repositories"][0]["repositoryUri"]
    image_uri = f"{repo_uri}:{_PUBLIC_TAG}"

    try:
        ecr.describe_images(repositoryName=repo_name, imageIds=[{"imageTag": _PUBLIC_TAG}])
        return image_uri  # already mirrored by an earlier check in this run
    except ClientError as e:
        if e.response["Error"]["Code"] != "ImageNotFoundException":
            raise

    body, blobs = _public_base_image(ctx, f"public.ecr.aws/{_PUBLIC_REPO}:{_PUBLIC_TAG}")
    manifest = json.loads(body)
    media_type = manifest["mediaType"]

    auth = ecr.get_authorization_token()["authorizationData"][0]
    basic_token = auth["authorizationToken"]
    proxy = ctx.endpoint_url(auth["proxyEndpoint"].rstrip("/"))

    for blob in [manifest["config"]] + manifest["layers"]:
        digest = blob["digest"]
        blob_bytes = blobs[digest]
        _push_blob(ctx, proxy, repo_name, basic_token, digest, blob_bytes)

    manifest_req = urllib.request.Request(
        f"{proxy}/v2/{repo_name}/manifests/{_PUBLIC_TAG}",
        data=body,
        headers={"Authorization": f"Basic {basic_token}", "Content-Type": media_type},
        method="PUT",
    )
    urllib.request.urlopen(manifest_req, timeout=30)

    return image_uri


def _algorithm_spec(ctx, command: str) -> dict:
    return {
        "TrainingImage": _ecr_training_image(ctx),
        "TrainingInputMode": "File",
        "ContainerEntrypoint": ["/bin/sh", "-c"],
        "ContainerArguments": [command],
    }


def _input_data_config(bucket: str, prefix: str) -> list:
    return [
        {
            "ChannelName": "training",
            "DataSource": {
                "S3DataSource": {
                    "S3DataType": "S3Prefix",
                    "S3Uri": f"s3://{bucket}/{prefix}/",
                    "S3DataDistributionType": "FullyReplicated",
                }
            },
        }
    ]


def _create_training_job_with_retry(sm, *, timeout_s: float = 60.0, **kwargs) -> dict:
    """CreateTrainingJob, retrying only while the brand-new execution role is not yet assumable.

    IAM role trust/permission changes are eventually consistent across services
    (https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_general.html#troubleshoot_general_eventual-consistency),
    and that propagation window has no condition to poll -- this bounded retry on the specific
    ValidationException it produces is what actually makes the wait correct, not a fixed sleep.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return sm.create_training_job(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            msg = (err.get("Message") or "").lower()
            if (
                err.get("Code") == "ValidationException"
                and ("assume role" in msg or "not authorized" in msg)
                and time.monotonic() < deadline
            ):
                time.sleep(5)
                continue
            raise


def _create_training_job(
    ctx,
    *,
    job_name: str,
    role_arn: str,
    bucket: str,
    input_prefix: str,
    output_prefix: str,
    command: str,
    max_runtime: int = 600,
) -> None:
    sm = ctx.client("sagemaker")
    _create_training_job_with_retry(
        sm,
        TrainingJobName=job_name,
        AlgorithmSpecification=_algorithm_spec(ctx, command),
        RoleArn=role_arn,
        InputDataConfig=_input_data_config(bucket, input_prefix),
        OutputDataConfig={"S3OutputPath": f"s3://{bucket}/{output_prefix}/"},
        ResourceConfig={"InstanceType": "ml.m5.large", "InstanceCount": 1, "VolumeSizeInGB": 5},
        StoppingCondition={"MaxRuntimeInSeconds": max_runtime},
        Tags=[{"Key": "sim2real", "Value": "write-s3-model-artifact"}],
    )

    def _cleanup():
        if sm.describe_training_job(TrainingJobName=job_name)["TrainingJobStatus"] != "InProgress":
            return
        try:
            sm.stop_training_job(TrainingJobName=job_name)
        except ClientError as exc:
            # A job that is not InProgress refuses the stop with ValidationException; anything else fails.
            if exc.response["Error"]["Code"] != "ValidationException" or sm.describe_training_job(TrainingJobName=job_name)["TrainingJobStatus"] == "InProgress":
                raise

    ctx.on_cleanup(_cleanup)


def _poll_terminal(ctx, job_name: str, *, timeout_s: float = 900, interval_s: float = 20):
    sm = ctx.client("sagemaker")
    deadline = time.monotonic() + timeout_s
    desc = sm.describe_training_job(TrainingJobName=job_name)
    while desc["TrainingJobStatus"] not in ("Completed", "Failed", "Stopped") and time.monotonic() < deadline:
        time.sleep(interval_s)
        desc = sm.describe_training_job(TrainingJobName=job_name)
    if desc["TrainingJobStatus"] not in ("Completed", "Failed", "Stopped"):
        raise AssertionError(
            f"training job {job_name} did not reach a terminal state within {timeout_s}s "
            f"(last status={desc['TrainingJobStatus']!r})"
        )
    return desc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
