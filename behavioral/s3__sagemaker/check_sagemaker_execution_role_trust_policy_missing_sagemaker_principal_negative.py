"""sagemaker-execution-role-trust-policy-missing-sagemaker-principal-negative."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sagemaker-execution-role-trust-policy-missing-sagemaker-principal-negative"
GROUP = "permission-boundary"
SERVICES = ["s3", "sagemaker"]


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateTrainingJob rejects a role trusted only by s3.amazonaws.com and creates no job, while a
    role that also trusts sagemaker.amazonaws.com is accepted."""
    bucket = _create_bucket(ctx)
    s3 = ctx.client("s3")
    s3.put_object(Bucket=bucket, Key="train/input.txt", Body=b"trust-negative-payload")

    bad_role_arn = _create_role(
        ctx,
        principals=["s3.amazonaws.com"],
        statements=[
            _s3_statement(bucket, ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]),
            _logs_statement(),
        ],
        prefix="trust-bad",
    )
    good_role_arn = _create_role(
        ctx,
        principals=["sagemaker.amazonaws.com", "s3.amazonaws.com"],
        statements=[
            _s3_statement(bucket, ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]),
            _logs_statement(),
            _ecr_statement(),
        ],
        prefix="trust-good",
    )

    sm = ctx.client("sagemaker")
    bad_job_name = ctx.unique_name("sim2real-sm-trust-bad-")

    def _attempt_bad():
        _create_training_job_with_retry(
            sm,
            TrainingJobName=bad_job_name,
            AlgorithmSpecification=_algorithm_spec(
                ctx, "cp /opt/ml/input/data/training/input.txt /opt/ml/model/model.txt"
            ),
            RoleArn=bad_role_arn,
            InputDataConfig=_input_data_config(bucket, "train"),
            OutputDataConfig={"S3OutputPath": f"s3://{bucket}/out-bad/"},
            ResourceConfig={"InstanceType": "ml.m5.large", "InstanceCount": 1, "VolumeSizeInGB": 5},
            StoppingCondition={"MaxRuntimeInSeconds": 300},
        )

    unassumable = (
        "ValidationException",
        f"Could not assume role {bad_role_arn}. Please ensure that the role exists and allows "
        f"principal 'sagemaker.amazonaws.com' to assume the role.",
    )
    error = _client_error(_attempt_bad)
    assert error == unassumable, f"expected the untrusted role to be refused as unassumable, got {error!r}"

    not_found = _client_error(lambda: sm.describe_training_job(TrainingJobName=bad_job_name))
    assert not_found == ("ValidationException", "Requested resource not found."), (
        f"training job must never have been created with the untrusted role, "
        f"but describe returned {not_found!r} instead of a not-found error"
    )

    good_job_name = ctx.unique_name("sim2real-sm-trust-good-")
    _create_training_job(
        ctx,
        job_name=good_job_name,
        role_arn=good_role_arn,
        bucket=bucket,
        input_prefix="train",
        output_prefix=f"out-good/{good_job_name}",
        command="cp /opt/ml/input/data/training/input.txt /opt/ml/model/model.txt",
    )
    desc = sm.describe_training_job(TrainingJobName=good_job_name)
    assert desc["TrainingJobStatus"] in ("InProgress", "Completed"), (
        f"positive control: a properly trusted role should be accepted, got "
        f"status={desc['TrainingJobStatus']!r} reason={desc.get('FailureReason')!r}"
    )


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
    # us-east-1 is the region-pinned exception: S3 rejects an explicit LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "trust-missing-sagemaker-principal"}]}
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
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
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


def _create_training_job_with_retry(sm, *, timeout_s: float = 30.0, poll_s: float = 5.0, **kwargs) -> dict:
    """CreateTrainingJob validates the role's trust policy synchronously, but a
    just-created role can still be reported as unassumable for a few seconds while
    IAM's trust/permission change propagates across services; retry only that
    transient signal, bounded by a deadline, so a genuinely untrusted role still
    surfaces its ValidationException promptly once the retry budget is exhausted."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return sm.create_training_job(**kwargs)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            msg = e.response["Error"].get("Message", "").lower()
            if code == "ValidationException" and "assume role" in msg and time.monotonic() < deadline:
                time.sleep(poll_s)
                continue
            raise


_DOCKER_V2 = "application/vnd.docker.distribution.manifest.v2+json"
_IMAGES: dict[int, tuple[object, str]] = {}


def _gzip_tar(name: str, payload: bytes) -> tuple[bytes, bytes]:
    """A one-file rootfs layer as (gzip, plain tar), with deterministic bytes."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        info = tarfile.TarInfo(name=name)
        info.size, info.mtime, info.mode = len(payload), 0, 0o644
        tf.addfile(info, io.BytesIO(payload))
    plain = raw.getvalue()
    return gzip.compress(plain, mtime=0), plain


def _upload_blob(ecr, repo_name: str, blob: bytes) -> dict:
    digest = "sha256:" + hashlib.sha256(blob).hexdigest()
    upload_id = ecr.initiate_layer_upload(repositoryName=repo_name)["uploadId"]
    ecr.upload_layer_part(
        repositoryName=repo_name, uploadId=upload_id, partFirstByte=0,
        partLastByte=len(blob) - 1, layerPartBlob=blob,
    )
    ecr.complete_layer_upload(repositoryName=repo_name, uploadId=upload_id, layerDigests=[digest])
    return {"size": len(blob), "digest": digest}


def _ecr_training_image(ctx) -> str:
    """CreateTrainingJob checks that the image's repository and tag exist, so push a one-layer image
    built from bytes this check ships through ECR's layer-upload API into a private repository it
    owns. The image never runs before the check's assertions, so its content grades nothing."""
    hit = _IMAGES.get(id(ctx))
    if hit and hit[0] is ctx:
        return hit[1]
    ecr = ctx.client("ecr")
    repo_name = ctx.unique_name("sim2real-sm-trust-img-").lower()
    repo_uri = ecr.create_repository(
        repositoryName=repo_name, tags=[{"Key": "sim2real", "Value": CHECK[:200]}]
    )["repository"]["repositoryUri"]

    def _cleanup():
        try:
            ecr.delete_repository(repositoryName=repo_name, force=True)
        except ClientError as exc:
            if not _gone(exc):
                raise

    ctx.on_cleanup(_cleanup)

    layer_gz, layer_raw = _gzip_tar("sim2real.txt", CHECK.encode("utf-8"))
    config = json.dumps({
        "architecture": "amd64",
        "os": "linux",
        "config": {},
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer_raw).hexdigest()]},
    }, sort_keys=True, separators=(",", ":")).encode()
    layer = _upload_blob(ecr, repo_name, layer_gz)
    config_desc = _upload_blob(ecr, repo_name, config)
    manifest = {
        "schemaVersion": 2,
        "mediaType": _DOCKER_V2,
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json", **config_desc},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", **layer}],
    }
    ecr.put_image(
        repositoryName=repo_name, imageManifest=json.dumps(manifest), imageTag="latest",
        imageManifestMediaType=_DOCKER_V2,
    )
    image_uri = f"{repo_uri}:latest"
    _IMAGES[id(ctx)] = (ctx, image_uri)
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
    )

    def _cleanup():
        try:
            desc = sm.describe_training_job(TrainingJobName=job_name)
            if desc["TrainingJobStatus"] == "InProgress":
                sm.stop_training_job(TrainingJobName=job_name)
        except ClientError as exc:
            if not _gone(exc) and (exc.response["Error"]["Code"] != "ValidationException" or sm.describe_training_job(TrainingJobName=job_name)["TrainingJobStatus"] == "InProgress"):
                raise

    ctx.on_cleanup(_cleanup)


def _client_error(fn) -> tuple[str, str]:
    """The (code, message) of the ClientError fn raises; raises AssertionError when fn succeeds."""
    try:
        fn()
    except ClientError as e:
        return e.response["Error"]["Code"], e.response["Error"].get("Message")
    raise AssertionError("the call succeeded, but AWS refuses it")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
