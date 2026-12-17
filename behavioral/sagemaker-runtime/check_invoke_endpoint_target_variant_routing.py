"""invoke-endpoint-target-variant-routing."""
from __future__ import annotations


from behavioral_harness import tags

CHECK = "invoke-endpoint-target-variant-routing"
GROUP = "data-plane"
SERVICES = ["sagemaker-runtime"]


# The local docker daemon pulls the base image (python:3.11-slim from Docker Hub) itself; every
# ECR and SageMaker call goes to the target.
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "dp:native", "plane:data")
def run(ctx) -> None:
    """On an endpoint with two production variants, TargetVariant routes each request to that variant:
    InvokedProductionVariant names it and the body starts with the variant id that only that
    variant's container holds."""
    image_uri = _build_and_push_echo_image(ctx)
    role_arn = _create_execution_role(ctx)
    sm = ctx.client("sagemaker")
    model_a = _with_role_propagation_retry(
        lambda: _create_model(ctx, sm, image_uri, role_arn, {"SIM2REAL_VARIANT_ID": "VariantA"})
    )
    model_b = _with_role_propagation_retry(
        lambda: _create_model(ctx, sm, image_uri, role_arn, {"SIM2REAL_VARIANT_ID": "VariantB"})
    )
    variants = [
        {
            "VariantName": "VariantA",
            "ModelName": model_a,
            "InitialInstanceCount": 1,
            "InstanceType": "ml.m5.large",
            "InitialVariantWeight": 1.0,
        },
        {
            "VariantName": "VariantB",
            "ModelName": model_b,
            "InitialInstanceCount": 1,
            "InstanceType": "ml.m5.large",
            "InitialVariantWeight": 1.0,
        },
    ]
    endpoint_name = _deploy_endpoint_with_role_propagation_retry(ctx, sm, variants)

    smr = ctx.client("sagemaker-runtime")
    resp_a = smr.invoke_endpoint(
        EndpointName=endpoint_name, Body=b"route-to-a", TargetVariant="VariantA"
    )
    resp_b = smr.invoke_endpoint(
        EndpointName=endpoint_name, Body=b"route-to-b", TargetVariant="VariantB"
    )
    assert resp_a["InvokedProductionVariant"] == "VariantA", (
        f"TargetVariant=VariantA must route to VariantA, "
        f"got InvokedProductionVariant={resp_a['InvokedProductionVariant']!r}"
    )
    assert resp_b["InvokedProductionVariant"] == "VariantB", (
        f"TargetVariant=VariantB must route to VariantB, "
        f"got InvokedProductionVariant={resp_b['InvokedProductionVariant']!r}"
    )

    body_a = resp_a["Body"].read()
    body_b = resp_b["Body"].read()
    assert body_a.startswith(b"VariantA|"), (
        "independent side-channel: the container that actually answered "
        f"TargetVariant=VariantA did not report SIM2REAL_VARIANT_ID=VariantA "
        f"(got body={body_a!r}); InvokedProductionVariant alone is the router's own "
        "self-report and is not sufficient evidence of real routing"
    )
    assert body_b.startswith(b"VariantB|"), (
        "independent side-channel: the container that actually answered "
        f"TargetVariant=VariantB did not report SIM2REAL_VARIANT_ID=VariantB "
        f"(got body={body_b!r}); InvokedProductionVariant alone is the router's own "
        "self-report and is not sufficient evidence of real routing"
    )


import json
import subprocess
import tempfile
import time
import urllib.parse
from pathlib import Path

from botocore.exceptions import ClientError


_APP_PY_SOURCE = r'''
import http.server
import os
import socketserver


VARIANT_ID = os.environ.get("SIM2REAL_VARIANT_ID", "unknown").encode()


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/ping":
            self.send_response(200)
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length else b""
        content_type = self.headers.get("Content-Type", "application/octet-stream")
        custom_attrs = self.headers.get("X-Amzn-SageMaker-Custom-Attributes")
        out = VARIANT_ID + b"|" + body

        if body == b"TRIGGER_MODEL_ERROR":
            payload = b"synthetic model failure"
            self.send_response(500)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        self.send_response(200)
        self.send_header("Content-Type", content_type)
        if custom_attrs is not None:
            self.send_header("X-Amzn-SageMaker-Custom-Attributes", custom_attrs)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        chunk_size = 4
        chunks = [out[i:i + chunk_size] for i in range(0, len(out), chunk_size)] or [b""]
        for c in chunks:
            self.wfile.write(("%X\r\n" % len(c)).encode("ascii"))
            self.wfile.write(c)
            self.wfile.write(b"\r\n")
        self.wfile.write(b"0\r\n\r\n")

    def log_message(self, fmt, *args):
        pass


class ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    server = ThreadingServer(("0.0.0.0", 8080), Handler)
    server.serve_forever()
'''

_DOCKERFILE_SOURCE = """FROM python:3.11-slim
COPY app.py /app.py
EXPOSE 8080
ENTRYPOINT ["python", "/app.py"]
"""


def _run_cmd(cmd, env, cwd=None, input_text=None):
    proc = subprocess.run(
        cmd, env=env, cwd=cwd, input=input_text,
        capture_output=True, text=True, timeout=600,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"command failed: {' '.join(cmd)}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc.stdout


def _build_and_push_echo_image(ctx):
    from fidelity_tests_runner import require_tools

    require_tools("aws", "docker")
    env = ctx.subprocess_env()
    ecr = ctx.client("ecr")
    repo_name = ctx.unique_name("sim2real-smrt-echo-").lower()
    create_resp = ecr.create_repository(
        repositoryName=repo_name, tags=[{"Key": "sim2real-check", "Value": CHECK}]
    )
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=repo_name, force=True))
    repo_uri = create_resp["repository"]["repositoryUri"]
    # The registry host is the one the target published; ctx.endpoint_url keeps it on the target.
    registry = urllib.parse.urlsplit(ctx.endpoint_url(repo_uri.split("/")[0])).netloc
    image_uri = f"{registry}/{repo_uri.split('/', 1)[1]}:latest"
    with tempfile.TemporaryDirectory() as build_dir:
        build_path = Path(build_dir)
        (build_path / "Dockerfile").write_text(_DOCKERFILE_SOURCE)
        (build_path / "app.py").write_text(_APP_PY_SOURCE)
        _run_cmd(["docker", "build", "-t", image_uri, "."], env=env, cwd=build_dir)
        password = _run_cmd(["aws", "ecr", "get-login-password", "--region", ctx.region], env=env).strip()
        _run_cmd(
            ["docker", "login", "--username", "AWS", "--password-stdin", registry],
            env=env, input_text=password,
        )
        _run_cmd(["docker", "push", image_uri], env=env)
    return image_uri


def _create_execution_role(ctx):
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-smrt-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    policy_arn = "arn:aws:iam::aws:policy/AmazonSageMakerFullAccess"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=policy_arn))
    return iam.get_role(RoleName=role_name)["Role"]["Arn"]


def _create_model(ctx, sm, image_uri, role_arn, environment):
    model_name = ctx.unique_name("sim2real-smrt-model-")
    sm.create_model(
        ModelName=model_name,
        PrimaryContainer={"Image": image_uri, "Environment": environment},
        ExecutionRoleArn=role_arn,
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: sm.delete_model(ModelName=model_name))
    return model_name


def _wait_for_endpoint_in_service(ctx, sm, endpoint_name, timeout_s=900.0, interval_s=15.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        desc = sm.describe_endpoint(EndpointName=endpoint_name)
        status = desc["EndpointStatus"]
        if status == "InService":
            return desc
        if status == "Failed":
            raise AssertionError(f"endpoint {endpoint_name} failed to deploy: {desc.get('FailureReason')}")
        time.sleep(interval_s)
    raise AssertionError(f"endpoint {endpoint_name} did not reach InService within {timeout_s}s")


def _deploy_endpoint(ctx, sm, variants):
    config_name = ctx.unique_name("sim2real-smrt-cfg-")
    sm.create_endpoint_config(
        EndpointConfigName=config_name,
        ProductionVariants=variants,
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: sm.delete_endpoint_config(EndpointConfigName=config_name))
    endpoint_name = ctx.unique_name("sim2real-smrt-ep-")
    sm.create_endpoint(
        EndpointName=endpoint_name,
        EndpointConfigName=config_name,
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: sm.delete_endpoint(EndpointName=endpoint_name))
    _wait_for_endpoint_in_service(ctx, sm, endpoint_name)
    return endpoint_name


def _looks_like_role_propagation_failure(reason):
    r = (reason or "").lower()
    return "role" in r and ("assum" in r or "authoriz" in r or "access" in r or "trust" in r)


def _with_role_propagation_retry(fn, timeout_s=90.0, interval_s=5.0):
    """A freshly-created IAM role can take a few seconds to propagate through IAM
    before SageMaker can validate or assume it -- confirmed on real AWS: CreateModel
    synchronously rejects the just-created role with ValidationException naming its
    trust policy. Retry the exact call, bounded, and only for that specific failure;
    any other error raises immediately."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return fn()
        except ClientError as e:
            if time.monotonic() >= deadline or not _looks_like_role_propagation_failure(str(e)):
                raise
            time.sleep(interval_s)


def _deploy_endpoint_with_role_propagation_retry(ctx, sm, variants, timeout_s=120.0, interval_s=15.0):
    """Same rationale as _with_role_propagation_retry, applied to the async endpoint
    deploy: if it reaches Failed status for that exact reason, retry the whole
    create-and-wait cycle, bounded -- any other failure reason raises immediately."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return _deploy_endpoint(ctx, sm, variants)
        except AssertionError as e:
            if time.monotonic() >= deadline or not _looks_like_role_propagation_failure(str(e)):
                raise
            time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
