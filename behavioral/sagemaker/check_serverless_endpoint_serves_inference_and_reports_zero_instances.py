"""serverless-endpoint-serves-inference-and-reports-zero-instances."""
from __future__ import annotations

import json
import subprocess
import tempfile
import time
import urllib.parse
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "serverless-endpoint-serves-inference-and-reports-zero-instances"
GROUP = "data-plane"
SERVICES = ["sagemaker"]


# The local docker daemon pulls the base image (python:3.11-slim from ECR Public) itself; every
# ECR and SageMaker call goes to the target.
@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A serverless endpoint variant reports CurrentServerlessConfig, CurrentInstanceCount 0 and no
    DesiredInstanceCount, and InvokeEndpoint on AllTraffic returns application/json predictions [2, 4, 6] computed by
    the container, which saw the request's content type and accept headers.
    """
    serverless = {"MemorySizeInMB": 2048, "MaxConcurrency": 1}
    image_uri = _build_and_push_container(ctx)
    role_arn = _execution_role(ctx)
    model_name = _create_model(ctx, image_uri, role_arn)
    endpoint_name = _create_endpoint(
        ctx, model_name,
        {"VariantName": "AllTraffic", "ServerlessConfig": dict(serverless)},
    )
    desc = _wait_in_service(ctx, endpoint_name)

    variants = desc["ProductionVariants"]
    assert len(variants) == 1, f"expected exactly one production variant, got {variants!r}"
    variant = variants[0]
    assert variant.get("CurrentServerlessConfig") == serverless, (
        f"expected CurrentServerlessConfig {serverless!r} on the InService variant, "
        f"got {variant.get('CurrentServerlessConfig')!r}"
    )
    assert variant.get("CurrentInstanceCount") == 0, (
        "a serverless variant owns no instances; expected CurrentInstanceCount 0, got "
        f"{variant.get('CurrentInstanceCount')!r}"
    )
    assert "DesiredInstanceCount" not in variant, (
        f"serverless variant reported an instance target it cannot have: {variant!r}"
    )

    smr = ctx.client("sagemaker-runtime")
    resp = smr.invoke_endpoint(
        EndpointName=endpoint_name,
        Body=json.dumps({"instances": [1, 2, 3]}).encode("utf-8"),
        ContentType="application/json",
        Accept="application/json",
    )
    assert resp["InvokedProductionVariant"] == "AllTraffic", (
        f"expected the serverless variant to serve the request, got "
        f"{resp['InvokedProductionVariant']!r}"
    )
    assert resp["ContentType"] == "application/json", (
        f"expected the container's Content-Type to be returned, got {resp['ContentType']!r}"
    )
    served = json.loads(resp["Body"].read())
    assert served.get("predictions") == [2, 4, 6], (
        f"expected the container's computed predictions [2, 4, 6], got {served!r}"
    )
    assert served.get("seen_content_type") == "application/json", (
        f"expected SageMaker to forward Content-Type to the container, container saw "
        f"{served.get('seen_content_type')!r}"
    )
    assert served.get("seen_accept") == "application/json", (
        f"expected SageMaker to forward Accept to the container, container saw "
        f"{served.get('seen_accept')!r}"
    )


# The model container. It is deliberately NOT an echo server: /invocations answers
# with a JSON document describing exactly what the container received (byte count,
# sha256, the request headers SageMaker forwarded) plus a process-local invocation
# counter, so a check can tell "SageMaker delivered my request to the container"
# apart from "SageMaker answered on the container's behalf".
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
        # an async config carrying only S3OutputPath answers an
        # acknowledgement with no FailureLocation key.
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


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
