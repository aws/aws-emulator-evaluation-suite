"""sagemaker-endpoint-deployment-model-data-s3-arn-resolution."""

from __future__ import annotations

import io
import json
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any

from behavioral_harness import tags
from fidelity_tests_runner import require_tools
from botocore.exceptions import ClientError

CHECK = "sagemaker-endpoint-deployment-model-data-s3-arn-resolution"
GROUP = "arn-resolution"
SERVICES = ["s3", "sagemaker"]

_SIM2REAL_TAGS = [
    {"Key": "sim2real", "Value": "endpoint-deployment-model-data-s3-arn-resolution"}
]


# The local docker daemon pulls the base image (python:3.11-slim from Docker Hub) itself; every
# ECR, S3 and SageMaker call goes to the target.
@tags("axis:happy-path", "cap:c1", "concern:representation", "dp:native", "plane:control", "plane:data")
def run(ctx) -> None:
    """DescribeEndpoint's EndpointConfigName resolves through DescribeEndpointConfig and DescribeModel to
    the exact S3 artifact of model A after creation and of the distinct model B after UpdateEndpoint
    returns to InService: the chain follows the endpoint's current config."""
    bucket = _create_bucket(ctx)
    image_uri = _build_and_push_ping_image(ctx)

    role_arn = _create_role(
        ctx,
        [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            _logs_statement(),
            _ecr_pull_statement(),
        ],
    )

    artifact_a = _upload_object(
        ctx,
        bucket,
        "model-a/artifact.tar.gz",
        _model_archive(b"sim2real-model-a-bytes"),
    )
    artifact_b = _upload_object(
        ctx,
        bucket,
        "model-b/artifact.tar.gz",
        _model_archive(b"sim2real-model-b-bytes"),
    )
    assert artifact_a != artifact_b

    model_a = _create_model_with_retry(ctx, image_uri, artifact_a, role_arn)
    model_b = _create_model_with_retry(ctx, image_uri, artifact_b, role_arn)

    config_a = _create_endpoint_config(ctx, model_a)
    config_b = _create_endpoint_config(ctx, model_b)

    sm = ctx.client("sagemaker")
    endpoint_name = ctx.unique_name("sim2real-sm-ep-")
    sm.create_endpoint(
        EndpointName=endpoint_name, EndpointConfigName=config_a, Tags=_SIM2REAL_TAGS
    )
    ctx.on_cleanup(lambda: _best_effort_delete_endpoint(ctx, endpoint_name))

    _wait_leave_transient_status(ctx, endpoint_name, "Creating")

    resolved_a = _resolve_endpoint_model_data_url(
        ctx, endpoint_name, expect_config=config_a
    )
    assert resolved_a == artifact_a, (
        f"freshly-created endpoint resolved to ModelDataUrl {resolved_a!r}, expected model A's "
        f"artifact {artifact_a!r}"
    )

    sm.update_endpoint(EndpointName=endpoint_name, EndpointConfigName=config_b)
    _wait_leave_transient_status(ctx, endpoint_name, "Updating")
    resolved_b = _resolve_endpoint_model_data_url(
        ctx, endpoint_name, expect_config=config_b
    )
    assert resolved_b == artifact_b, (
        f"after UpdateEndpoint onto config B, endpoint resolved to ModelDataUrl {resolved_b!r}, "
        f"expected model B's artifact {artifact_b!r} -- not model A's {artifact_a!r}"
    )
    assert resolved_b != resolved_a


def _wait_leave_transient_status(
    ctx, endpoint_name: str, transient_status: str, timeout_s: float = 900.0
) -> str:
    """Bounded poll: wait for EndpointStatus to leave *transient_status*, then assert it
    landed InService rather than Failed.

    Used for both transitions this check drives through: Creating (after CreateEndpoint)
    and Updating (after UpdateEndpoint); DescribeEndpoint reports the new EndpointConfigName
    only once Updating returns to InService.
    """
    sm = ctx.client("sagemaker")
    deadline = time.monotonic() + timeout_s
    desc: dict[str, Any] = {}
    while time.monotonic() < deadline:
        desc = sm.describe_endpoint(EndpointName=endpoint_name)
        status = desc.get("EndpointStatus")
        if status != transient_status:
            assert status == "InService", (
                f"endpoint {endpoint_name!r} left {transient_status!r} with status {status!r}: "
                f"{desc.get('FailureReason', 'no FailureReason')}"
            )
            return status
        time.sleep(5)
    raise AssertionError(
        f"endpoint {endpoint_name!r} still {transient_status!r} after {timeout_s}s"
    )


def _resolve_endpoint_model_data_url(
    ctx, endpoint_name: str, expect_config: str
) -> str:
    """DescribeEndpoint -> DescribeEndpointConfig -> DescribeModel, following the DECLARED chain.

    By the time this is called, `_wait_leave_transient_status` has already confirmed
    EndpointStatus is InService with the relevant transition complete, so
    EndpointConfigName should already read *expect_config* -- this poll is a short
    confirmation, not the wait that makes it true.
    """
    sm = ctx.client("sagemaker")
    deadline = time.monotonic() + 60.0
    ep_desc: dict[str, Any] = {}
    while time.monotonic() < deadline:
        ep_desc = sm.describe_endpoint(EndpointName=endpoint_name)
        if ep_desc.get("EndpointConfigName") == expect_config:
            break
        time.sleep(2)
    assert ep_desc.get("EndpointConfigName") == expect_config, (
        f"DescribeEndpoint never reflected EndpointConfigName={expect_config!r}, "
        f"saw {ep_desc.get('EndpointConfigName')!r}"
    )

    config_desc = sm.describe_endpoint_config(EndpointConfigName=expect_config)
    model_name = config_desc["ProductionVariants"][0]["ModelName"]

    model_desc = sm.describe_model(ModelName=model_name)
    return model_desc["PrimaryContainer"]["ModelDataUrl"]


def _best_effort_delete_endpoint(ctx, endpoint_name: str) -> None:
    sm = ctx.client("sagemaker")
    try:
        sm.delete_endpoint(EndpointName=endpoint_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise


_PING_APP_PY_SOURCE = r"""
import http.server


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/ping" else 404)
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if length:
            self.rfile.read(length)
        self.send_response(200)
        self.end_headers()

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    http.server.HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
"""

_PING_DOCKERFILE_SOURCE = """FROM python:3.11-slim
COPY app.py /app.py
EXPOSE 8080
ENTRYPOINT ["python", "/app.py"]
"""


def _run_cmd(
    cmd: list[str],
    env: dict[str, str],
    cwd: str | None = None,
    input_text: str | None = None,
) -> str:
    proc = subprocess.run(
        cmd,
        env=env,
        cwd=cwd,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=600,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"command failed: {' '.join(cmd)}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc.stdout


def _build_and_push_ping_image(ctx) -> str:
    """A minimal self-built container that only answers /ping -- it never reads ModelDataUrl,
    so the ARN-resolution chain under test is decoupled from needing a real, loadable ML model.
    """
    require_tools("docker", "aws")
    env = ctx.subprocess_env()
    ecr = ctx.client("ecr")
    repo_name = ctx.unique_name("sim2real-sm-arn-ping-").lower()
    create_resp = ecr.create_repository(repositoryName=repo_name, tags=_SIM2REAL_TAGS)
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=repo_name, force=True))
    repo_uri = create_resp["repository"]["repositoryUri"]
    # The registry host is the one the target published; ctx.endpoint_url keeps it on the target.
    registry = urllib.parse.urlsplit(ctx.endpoint_url(repo_uri.split("/")[0])).netloc
    image_uri = f"{registry}/{repo_uri.split('/', 1)[1]}:latest"
    with tempfile.TemporaryDirectory() as build_dir:
        build_path = Path(build_dir)
        (build_path / "Dockerfile").write_text(_PING_DOCKERFILE_SOURCE)
        (build_path / "app.py").write_text(_PING_APP_PY_SOURCE)
        _run_cmd(["docker", "build", "-t", image_uri, "."], env=env, cwd=build_dir)
        password = _run_cmd(
            ["aws", "ecr", "get-login-password", "--region", ctx.region], env=env
        ).strip()
        _run_cmd(
            ["docker", "login", "--username", "AWS", "--password-stdin", registry],
            env=env,
            input_text=password,
        )
        _run_cmd(["docker", "push", image_uri], env=env)
    return image_uri


def _ecr_pull_statement() -> dict[str, Any]:
    """SageMaker's hosting fleet pulls the container image using the endpoint's OWN execution
    role, not an AWS-managed identity -- so a role scoped only to S3 + Logs (this check's
    original policy) leaves CreateEndpoint unable to pull the self-built image at all.
    GetAuthorizationToken has no resource-level permissions; the rest are left at "*" too since
    the repo is fresh-created per run and its ARN is not yet known when this policy is built.
    """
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


def _logs_statement() -> dict[str, Any]:
    return {
        "Effect": "Allow",
        "Action": [
            "logs:CreateLogGroup",
            "logs:CreateLogStream",
            "logs:PutLogEvents",
            "logs:DescribeLogStreams",
        ],
        "Resource": "*",
    }


def _create_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-sm-s3-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(
            Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": _SIM2REAL_TAGS})
    return name


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    s3 = ctx.client("s3")
    try:
        paginator = s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket):
            objs = page.get("Contents", [])
            if objs:
                failed = s3.delete_objects(
                    Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in objs]}
                ).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _create_role(ctx, statements: list[dict[str, Any]]) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sm-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "sagemaker.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_SIM2REAL_TAGS
    )["Role"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="sim2real-inline",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    return role["Arn"]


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


def _model_archive(payload: bytes) -> bytes:
    """A real tar.gz SageMaker can uncompress at endpoint creation: AWS unpacks the model
    archive as part of CreateEndpoint and rejects arbitrary bytes with a FailureReason naming
    the object key: "Model data archive cannot be uncompressed".
    """
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo(name="model.bin")
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def _upload_object(ctx, bucket: str, key: str, body: bytes) -> str:
    s3 = ctx.client("s3")
    s3.put_object(Bucket=bucket, Key=key, Body=body)
    return f"s3://{bucket}/{key}"


def _call_with_role_propagation_retry(
    fn, timeout_s: float = 90.0, interval_s: float = 5.0
):
    deadline = time.monotonic() + timeout_s
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 - IAM role propagation is eventually consistent
            msg = str(exc)
            if any(
                tok in msg
                for tok in (
                    "is not authorized",
                    "cannot be assumed",
                    "Unable to assume",
                    "Could not assume role",
                    "Could not access model data",
                    "Please ensure that the role exists",
                )
            ):
                last_exc = exc
                time.sleep(interval_s)
                continue
            raise
    assert last_exc is not None
    raise last_exc


def _create_model_with_retry(
    ctx, image_uri: str, model_data_url: str, role_arn: str
) -> str:
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-sm-model-")

    def _create():
        sm.create_model(
            ModelName=name,
            PrimaryContainer={"Image": image_uri, "ModelDataUrl": model_data_url},
            ExecutionRoleArn=role_arn,
            Tags=_SIM2REAL_TAGS,
        )

    _call_with_role_propagation_retry(_create)
    ctx.on_cleanup(lambda: sm.delete_model(ModelName=name))
    return name


def _create_endpoint_config(
    ctx, model_name: str, variant_name: str = "AllTraffic"
) -> str:
    sm = ctx.client("sagemaker")
    config_name = ctx.unique_name("sim2real-sm-epc-")
    sm.create_endpoint_config(
        EndpointConfigName=config_name,
        ProductionVariants=[
            {
                "VariantName": variant_name,
                "ModelName": model_name,
                "InitialInstanceCount": 1,
                "InstanceType": "ml.m5.large",
                "InitialVariantWeight": 1.0,
            }
        ],
        Tags=_SIM2REAL_TAGS,
    )
    ctx.on_cleanup(lambda: sm.delete_endpoint_config(EndpointConfigName=config_name))
    return config_name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
