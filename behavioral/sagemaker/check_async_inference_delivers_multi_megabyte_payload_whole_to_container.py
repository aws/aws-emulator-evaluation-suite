"""async-inference-delivers-multi-megabyte-payload-whole-to-container."""
from __future__ import annotations

import hashlib
import os
import json
import subprocess
import tempfile
import time
import urllib.parse
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "async-inference-delivers-multi-megabyte-payload-whole-to-container"
GROUP = "data-plane"
SERVICES = ["sagemaker"]


# The local docker daemon pulls the base image (python:3.11-slim from ECR Public) itself; every
# ECR and SageMaker call goes to the target.
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeEndpointAsync answers 202 with an InferenceId and Output/FailureLocation under the
    configured prefixes, the container receives the whole 8 MiB input (byte count and sha256 match)
    with its ContentType, and no object is written at the FailureLocation."""
    payload = os.urandom(8 * 1024 * 1024)
    digest = hashlib.sha256(payload).hexdigest()

    image_uri = _build_and_push_container(ctx)
    bucket = _create_bucket(ctx)
    role_arn = _execution_role(ctx, s3_bucket=bucket)
    model_name = _create_model(ctx, image_uri, role_arn)
    output_prefix = f"s3://{bucket}/async-output/"
    failure_prefix = f"s3://{bucket}/async-failure/"
    endpoint_name = _create_endpoint(
        ctx, model_name,
        {"VariantName": "AllTraffic", "InitialInstanceCount": 1,
         "InstanceType": "ml.m5.large", "InitialVariantWeight": 1.0},
        async_output_prefix=output_prefix, async_failure_prefix=failure_prefix,
    )
    _wait_in_service(ctx, endpoint_name)

    s3 = ctx.client("s3")
    input_key = "async-input/payload.bin"
    s3.put_object(Bucket=bucket, Key=input_key, Body=payload)

    smr = ctx.client("sagemaker-runtime")
    resp = smr.invoke_endpoint_async(
        EndpointName=endpoint_name,
        InputLocation=f"s3://{bucket}/{input_key}",
        ContentType="application/octet-stream",
    )
    assert resp["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"expected the async request to be ACCEPTED (202), got "
        f"{resp['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert resp.get("InferenceId"), (
        f"expected a server-minted InferenceId on the acknowledgement, got {resp!r}"
    )
    out_bucket, out_key = _parse_s3_uri(resp["OutputLocation"])
    assert out_bucket == bucket, (
        f"expected OutputLocation in the configured bucket {bucket!r}, got {resp['OutputLocation']!r}"
    )
    assert out_key.startswith("async-output/"), (
        f"expected OutputLocation under the configured prefix, got {resp['OutputLocation']!r}"
    )
    fail_bucket, fail_key = _parse_s3_uri(resp["FailureLocation"])
    assert fail_bucket == bucket, (
        f"expected FailureLocation in the configured bucket, got {resp['FailureLocation']!r}"
    )
    assert fail_key.startswith("async-failure/"), (
        f"expected FailureLocation under the configured failure prefix, got "
        f"{resp['FailureLocation']!r}"
    )

    result = json.loads(_poll_for_s3_object(ctx, out_bucket, out_key, timeout_s=600.0))
    assert result.get("request_bytes") == len(payload), (
        f"the container received {result.get('request_bytes')!r} bytes of the "
        f"{len(payload)}-byte async input"
    )
    assert result.get("sha256") == digest, (
        f"the container's digest {result.get('sha256')!r} does not match the uploaded "
        f"payload digest {digest!r}: the async worker did not deliver the object intact"
    )
    assert result.get("seen_content_type") == "application/octet-stream", (
        "expected InvokeEndpointAsync's ContentType to be forwarded to the container, "
        f"container saw {result.get('seen_content_type')!r}"
    )
    # The failure path stayed empty: a delivered-and-successful request writes only the
    # output object.
    fail_head = _error_response(lambda: ctx.client("s3").head_object(Bucket=fail_bucket, Key=fail_key))
    assert fail_head["ResponseMetadata"]["HTTPStatusCode"] == 404, (
        f"a successful async inference also wrote {resp['FailureLocation']!r}: {fail_head!r}"
    )


# The model container answers /invocations with what it received (byte count, sha256, forwarded
# headers) and an invocation counter, so a check can tell SageMaker delivering the request to
# the container apart from SageMaker answering on its behalf.
_APP_PY = r"""
import hashlib
import http.server
import json
import socketserver

STATE = {"n": 0}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code, payload, ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self._send(200 if self.path == "/ping" else 404, b"{}")

    def do_POST(self):
        want = int(self.headers.get("Content-Length") or 0)
        body = b""
        while len(body) < want:
            chunk = self.rfile.read(min(65536, want - len(body)))
            if not chunk:
                break
            body += chunk
        if self.path != "/invocations":
            self._send(404, b"{}")
            return
        STATE["n"] += 1
        out = {
            "invocations": STATE["n"],
            "request_bytes": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
            "seen_content_type": self.headers.get("Content-Type"),
            "seen_accept": self.headers.get("Accept"),
        }
        try:
            req = json.loads(body)
        except Exception:
            out["mode"] = "raw"
        else:
            out["mode"] = "json"
            instances = req.get("instances") if isinstance(req, dict) else None
            if isinstance(instances, list):
                out["predictions"] = [x * 2 for x in instances]
        self._send(200, json.dumps(out, sort_keys=True).encode("utf-8"))

    def log_message(self, *args):
        pass


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


Server(("0.0.0.0", 8080), Handler).serve_forever()
"""

_DOCKERFILE = (
    "FROM public.ecr.aws/docker/library/python:3.11-slim\n"
    "COPY app.py /app.py\n"
    "EXPOSE 8080\n"
    'ENTRYPOINT ["python", "/app.py"]\n'
)

def _run_cmd(cmd, env, cwd=None, stdin_text=None):
    proc = subprocess.run(
        cmd, env=env, cwd=cwd, input=stdin_text,
        capture_output=True, text=True, timeout=900,
    )
    assert proc.returncode == 0, (
        f"command {cmd!r} failed rc={proc.returncode!r} stdout={proc.stdout[-400:]!r} "
        f"stderr={proc.stderr[-400:]!r}"
    )
    return proc.stdout


def _build_and_push_container(ctx):
    """Build the inference container locally and push it to a private ECR repo this
    check creates. Nothing pre-existing is used: the image is the check's own artifact,
    so the check is portable to a fresh account and to any region."""
    require_tools("docker", "aws")
    env = ctx.subprocess_env()
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-smdp-").lower()
    created = ecr.create_repository(
        repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=repo, force=True))
    repo_uri = created["repository"]["repositoryUri"]
    # The registry host is the one the target published; ctx.endpoint_url keeps it on the target.
    registry = urllib.parse.urlsplit(ctx.endpoint_url(repo_uri.split("/")[0])).netloc
    image_uri = f"{registry}/{repo_uri.split('/', 1)[1]}:latest"
    with tempfile.TemporaryDirectory() as build_dir:
        Path(build_dir, "Dockerfile").write_text(_DOCKERFILE)
        Path(build_dir, "app.py").write_text(_APP_PY)
        _run_cmd(["docker", "build", "-t", image_uri, "."], env=env, cwd=build_dir)
    password = _run_cmd(["aws", "ecr", "get-login-password", "--region", ctx.region], env=env).strip()
    _run_cmd(["docker", "login", "--username", "AWS", "--password-stdin", registry],
             env=env, stdin_text=password)
    _run_cmd(["docker", "push", image_uri], env=env)
    return image_uri


def _execution_role(ctx, s3_bucket=None):
    """A SageMaker execution role the check creates itself. When the endpoint needs to
    read/write S3 (async inference), the grant is an inline policy scoped to the bucket
    this check created rather than a broad managed policy."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-smdp-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sagemaker.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    managed = "arn:aws:iam::aws:policy/AmazonSageMakerFullAccess"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=managed)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=managed))
    if s3_bucket is not None:
        inline = "sim2real-async-io"
        iam.put_role_policy(
            RoleName=role_name, PolicyName=inline,
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                    "Resource": [f"arn:aws:s3:::{s3_bucket}", f"arn:aws:s3:::{s3_bucket}/*"],
                }],
            }),
        )
        ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=inline))
    return iam.get_role(RoleName=role_name)["Role"]["Arn"]


def _create_model(ctx, image_uri, role_arn):
    """CreateModel answers ValidationException while the just-created role is still
    propagating through IAM, which exposes no condition to poll -- so the SAME call is
    retried on exactly that code, bounded, rather than slept in front of."""
    sm = ctx.client("sagemaker")
    model_name = ctx.unique_name("sim2real-smdp-model-")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            sm.create_model(
                ModelName=model_name,
                PrimaryContainer={"Image": image_uri},
                ExecutionRoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code == "ValidationException" and time.monotonic() < deadline:
                time.sleep(5.0)
                continue
            raise
    ctx.on_cleanup(lambda: sm.delete_model(ModelName=model_name))
    return model_name


def _create_endpoint(ctx, model_name, variant, async_output_prefix=None,
                     async_failure_prefix=None):
    sm = ctx.client("sagemaker")
    config_name = ctx.unique_name("sim2real-smdp-cfg-")
    variant = dict(variant)
    variant["ModelName"] = model_name
    kwargs = {
        "EndpointConfigName": config_name,
        "ProductionVariants": [variant],
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    if async_output_prefix is not None:
        # S3FailurePath is what makes InvokeEndpointAsync return FailureLocation at all:
        # an async config carrying only S3OutputPath answers an acknowledgement with no
        # FailureLocation key.
        output = {"S3OutputPath": async_output_prefix}
        if async_failure_prefix is not None:
            output["S3FailurePath"] = async_failure_prefix
        kwargs["AsyncInferenceConfig"] = {"OutputConfig": output}
    sm.create_endpoint_config(**kwargs)
    ctx.on_cleanup(lambda: sm.delete_endpoint_config(EndpointConfigName=config_name))
    endpoint_name = ctx.unique_name("sim2real-smdp-ep-")
    sm.create_endpoint(
        EndpointName=endpoint_name,
        EndpointConfigName=config_name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: sm.delete_endpoint(EndpointName=endpoint_name))
    return endpoint_name


def _wait_in_service(ctx, endpoint_name, timeout_s=1500.0):
    sm = ctx.client("sagemaker")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        desc = sm.describe_endpoint(EndpointName=endpoint_name)
        last = desc["EndpointStatus"]
        if last == "InService":
            return desc
        assert last != "Failed", (
            f"endpoint {endpoint_name!r} reached Failed: {desc.get('FailureReason')!r}"
        )
        time.sleep(2.0)
    raise AssertionError(
        f"endpoint {endpoint_name!r} did not reach InService within {timeout_s}s; last status {last!r}"
    )


def _error_response(fn):
    """Return the botocore error response of a call that real AWS must refuse.

    An unexpected SUCCESS raises rather than returning a falsy sentinel: a target that
    accepts input real AWS rejects is the strongest signal this check can produce, and
    it must not be reported as an error-code mismatch.
    """
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(
        f"call unexpectedly SUCCEEDED where real AWS rejects it; response was {resp!r}"
    )


def _create_bucket(ctx):
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-smdp-").lower().replace("_", "-")
    # us-east-1 is the one region where CreateBucket rejects an explicit
    # LocationConstraint; this branches on ctx.region, so it is right in any region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _empty_and_delete_bucket(ctx, bucket):
    s3 = ctx.client("s3")
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _parse_s3_uri(uri):
    from urllib.parse import urlparse

    parsed = urlparse(uri)
    assert parsed.scheme == "s3", f"expected an s3:// URI, got {uri!r}"
    key = parsed.path.lstrip("/")
    assert parsed.netloc and key, f"expected bucket and key in {uri!r}, parsed {parsed!r}"
    return parsed.netloc, key


def _poll_for_s3_object(ctx, bucket, key, timeout_s=600.0):
    s3 = ctx.client("s3")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            return s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in ("NoSuchKey", "404"):
                time.sleep(5.0)
                continue
            raise
    raise AssertionError(f"s3://{bucket}/{key} never appeared within {timeout_s}s")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
