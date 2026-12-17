"""invoke-endpoint-response-stream-model-error."""
from __future__ import annotations


from behavioral_harness import tags

CHECK = "invoke-endpoint-response-stream-model-error"
GROUP = "error-semantics"
SERVICES = ["sagemaker-runtime"]


# The local docker daemon pulls the base image (python:3.11-slim from Docker Hub) itself; every
# ECR and SageMaker call goes to the target.
@tags("axis:rejection", "cap:c3", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "dp:native", "plane:data")
def run(ctx) -> None:
    """InvokeEndpointWithResponseStream surfaces a container 500 as ModelError with the exact Message,
    OriginalStatusCode 500 and the container body in OriginalMessage, while a normal streaming call to
    the same endpoint returns b'stream-ok'."""
    image_uri = _build_and_push_echo_image(ctx)
    role_arn = _create_execution_role(ctx)
    endpoint_name, _model_name = _deploy_model_endpoint(ctx, image_uri, role_arn)

    smr = ctx.client("sagemaker-runtime")

    # Positive control: a normal streaming invocation still succeeds.
    ok_resp = smr.invoke_endpoint_with_response_stream(EndpointName=endpoint_name, Body=b"stream-ok")
    collected = bytearray()
    for event in ok_resp["Body"]:
        part = event.get("PayloadPart")
        if part is not None:
            collected += part["Bytes"]
    assert bytes(collected) == b"stream-ok", f"expected b'stream-ok', got {bytes(collected)!r}"

    from botocore.exceptions import ClientError

    expected_msg = (
        'Received server error (500) from primary with message "synthetic model failure". '
        f"See https://{ctx.region}.console.aws.amazon.com/cloudwatch/home?region={ctx.region}"
        f"#logEventViewer:group=/aws/sagemaker/Endpoints/{endpoint_name} "
        f"in account {ctx.account} for more information."
    )
    try:
        smr.invoke_endpoint_with_response_stream(EndpointName=endpoint_name, Body=b"TRIGGER_MODEL_ERROR")
        raise AssertionError("expected ModelError when the container returns HTTP 500 for a streaming invoke")
    except ClientError as exc:
        error = exc.response["Error"]
        assert error["Code"] == "ModelError", f"unexpected error code: {error}"
        assert error["Message"] == expected_msg, f"expected {expected_msg!r}, got {error['Message']!r}"
        assert exc.response.get("OriginalStatusCode") == 500, f"unexpected response: {exc.response}"
        assert exc.response.get("OriginalMessage") == "synthetic model failure", (
            f"unexpected response: {exc.response}"
        )


import json
import subprocess
import tempfile
import time
import urllib.parse
from pathlib import Path


_APP_PY_SOURCE = r'''
import http.server
import socketserver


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
        chunks = [body[i:i + chunk_size] for i in range(0, len(body), chunk_size)] or [b""]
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
    role_arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]
    return role_arn


def _create_model_with_role_propagation_retry(sm, model_name, image_uri, role_arn, timeout_s=120.0, interval_s=5.0):
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            sm.create_model(
                ModelName=model_name,
                PrimaryContainer={"Image": image_uri},
                ExecutionRoleArn=role_arn,
                Tags=[{"Key": "sim2real-check", "Value": CHECK}],
            )
            return
        except ClientError as exc:
            error = exc.response.get("Error", {})
            message = error.get("Message", "")
            not_yet_assumable = error.get("Code") == "ValidationException" and "assume" in message.lower()
            if not_yet_assumable and time.monotonic() < deadline:
                time.sleep(interval_s)
                continue
            raise


def _wait_for_endpoint_in_service(ctx, endpoint_name, timeout_s=900.0, interval_s=15.0):
    sm = ctx.client("sagemaker")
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


def _deploy_model_endpoint(ctx, image_uri, role_arn, production_variants=None, async_output_s3=None):
    sm = ctx.client("sagemaker")
    model_name = ctx.unique_name("sim2real-smrt-model-")
    _create_model_with_role_propagation_retry(sm, model_name, image_uri, role_arn)
    ctx.on_cleanup(lambda: sm.delete_model(ModelName=model_name))
    config_name = ctx.unique_name("sim2real-smrt-cfg-")
    variants = production_variants or [
        {
            "VariantName": "AllTraffic",
            "InitialInstanceCount": 1,
            "InstanceType": "ml.m5.large",
            "InitialVariantWeight": 1.0,
        }
    ]
    for v in variants:
        v.setdefault("ModelName", model_name)
    kwargs = {
        "EndpointConfigName": config_name,
        "ProductionVariants": variants,
        "Tags": [{"Key": "sim2real-check", "Value": CHECK}],
    }
    if async_output_s3:
        kwargs["AsyncInferenceConfig"] = {"OutputConfig": {"S3OutputPath": async_output_s3}}
    sm.create_endpoint_config(**kwargs)
    ctx.on_cleanup(lambda: sm.delete_endpoint_config(EndpointConfigName=config_name))
    endpoint_name = ctx.unique_name("sim2real-smrt-ep-")
    sm.create_endpoint(
        EndpointName=endpoint_name,
        EndpointConfigName=config_name,
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: sm.delete_endpoint(EndpointName=endpoint_name))
    _wait_for_endpoint_in_service(ctx, endpoint_name)
    return endpoint_name, model_name


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
