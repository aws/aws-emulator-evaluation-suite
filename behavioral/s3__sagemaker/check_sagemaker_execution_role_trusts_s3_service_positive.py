"""sagemaker-execution-role-trusts-s3-service-positive."""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "sagemaker-execution-role-trusts-s3-service-positive"
GROUP = "iam-trust"
SERVICES = ["s3", "sagemaker"]


# The local docker daemon pulls the base image (alpine from ECR Public) itself; its blobs
# go to the registry the target publishes, and every ECR, IAM, S3 and SageMaker call goes to
# the target.
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A role trusting sagemaker.amazonaws.com and s3.amazonaws.com is accepted as a training-job
    execution role, and the job advances past "Starting", so SageMaker assumed it."""
    bucket = _create_bucket(ctx)
    role_arn = _create_role(
        ctx,
        principals=["sagemaker.amazonaws.com", "s3.amazonaws.com"],
        statements=[
            _s3_statement(bucket, ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]),
            _logs_statement(),
            _ecr_statement(),
        ],
        prefix="trust-ok",
    )

    s3 = ctx.client("s3")
    s3.put_object(Bucket=bucket, Key="train/input.txt", Body=b"iam-trust-positive-payload")

    job_name = ctx.unique_name("sim2real-sm-trust-ok-")
    _create_training_job(
        ctx,
        job_name=job_name,
        role_arn=role_arn,
        bucket=bucket,
        input_prefix="train",
        output_prefix=f"out/{job_name}",
        command="cp /opt/ml/input/data/training/input.txt /opt/ml/model/model.txt",
    )

    desc = _poll_role_accepted(ctx, job_name)
    assert desc["TrainingJobStatus"] != "Failed", (
        f"role should have been usable, but job failed: {desc.get('FailureReason')}"
    )
    assert desc["TrainingJobStatus"] == "Completed" or desc.get("SecondaryStatus") not in (None, "Starting"), (
        f"job never advanced past its initial Starting phase within the poll window "
        f"(status={desc['TrainingJobStatus']!r}, secondary={desc.get('SecondaryStatus')!r}) "
        "-- the execution role was never actually usable by SageMaker"
    )

    sm = ctx.client("sagemaker")
    try:
        sm.stop_training_job(TrainingJobName=job_name)
    except ClientError:
        pass


# ===== helpers =====


def _gone(exc: ClientError) -> bool:
    """The error says the resource does not exist: never created, or already deleted."""
    err = exc.response["Error"]
    msg = err.get("Message", "").lower()
    return err["Code"] in ("ResourceNotFound", "NoSuchEntity", "NoSuchBucket", "RepositoryNotFoundException") or (
        err["Code"] in ("ValidationException", "ValidationError")
        and any(t in msg for t in ("not found", "does not exist", "could not find"))
    )


def _create_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-sm-s3-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        # us-east-1 is the sole region that rejects an explicit LocationConstraint on
        # CreateBucket; every other region requires one. Not a region pin for this check
        # (checks run us-west-2) -- just S3's own API quirk.
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "trust-ok"}]})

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
        Tags=[{"Key": "sim2real", "Value": "trust-ok"}],
    )["Role"]["Arn"]
    if statements:
        iam.put_role_policy(
            RoleName=role_name,
            PolicyName="inline-access",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )

    def _cleanup():
        try:
            iam.delete_role_policy(RoleName=role_name, PolicyName="inline-access")
        except ClientError as exc:
            if not _gone(exc):
                raise
        try:
            iam.delete_role(RoleName=role_name)
        except ClientError as exc:
            if not _gone(exc):
                raise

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
            tags=[{"Key": "sim2real", "Value": "trust-ok"}],
        )
    except ClientError as e:
        if e.response["Error"]["Code"] != "RepositoryAlreadyExistsException":
            raise

    def _cleanup():
        try:
            ecr.delete_repository(repositoryName=repo_name, force=True)
        except ClientError as exc:
            if not _gone(exc):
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
    role_propagation_deadline_s: float = 60.0,
) -> None:
    sm = ctx.client("sagemaker")
    kwargs = dict(
        TrainingJobName=job_name,
        AlgorithmSpecification=_algorithm_spec(ctx, command),
        RoleArn=role_arn,
        InputDataConfig=_input_data_config(bucket, input_prefix),
        OutputDataConfig={"S3OutputPath": f"s3://{bucket}/{output_prefix}/"},
        ResourceConfig={"InstanceType": "ml.m5.large", "InstanceCount": 1, "VolumeSizeInGB": 5},
        StoppingCondition={"MaxRuntimeInSeconds": max_runtime},
        Tags=[{"Key": "sim2real", "Value": "trust-ok"}],
    )
    # IAM role trust/permission changes are eventually consistent across services, so the
    # role we just created may not yet be assumable everywhere; retry the specific rejection
    # that means "not ready yet" instead of guessing how long to sleep beforehand.
    # https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_general.html#troubleshoot_general_eventual-consistency
    deadline = time.monotonic() + role_propagation_deadline_s
    while True:
        try:
            sm.create_training_job(**kwargs)
            break
        except ClientError as e:
            code = e.response["Error"]["Code"]
            msg = e.response["Error"].get("Message", "").lower()
            role_not_ready = "assume role" in msg or "not authorized" in msg or "trust" in msg
            if code == "ValidationException" and role_not_ready and time.monotonic() < deadline:
                time.sleep(5)
                continue
            raise

    def _cleanup():
        try:
            desc = sm.describe_training_job(TrainingJobName=job_name)
            if desc["TrainingJobStatus"] == "InProgress":
                sm.stop_training_job(TrainingJobName=job_name)
        except ClientError as exc:
            if not _gone(exc) and (exc.response["Error"]["Code"] != "ValidationException" or sm.describe_training_job(TrainingJobName=job_name)["TrainingJobStatus"] == "InProgress"):
                raise

    ctx.on_cleanup(_cleanup)


def _poll_role_accepted(ctx, job_name: str, *, timeout_s: float = 400, interval_s: float = 15):
    sm = ctx.client("sagemaker")
    deadline = time.monotonic() + timeout_s
    desc = sm.describe_training_job(TrainingJobName=job_name)
    while (
        desc["TrainingJobStatus"] == "InProgress"
        and desc.get("SecondaryStatus") in (None, "Starting")
        and time.monotonic() < deadline
    ):
        time.sleep(interval_s)
        desc = sm.describe_training_job(TrainingJobName=job_name)
    return desc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
