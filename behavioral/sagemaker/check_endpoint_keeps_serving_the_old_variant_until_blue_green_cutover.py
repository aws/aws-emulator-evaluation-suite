"""endpoint-keeps-serving-the-old-variant-until-blue-green-cutover."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "endpoint-keeps-serving-the-old-variant-until-blue-green-cutover"
GROUP = "state-machine"
SERVICES = ["sagemaker"]


# The local docker daemon pulls the base image (python:3.11-slim from Docker Hub) itself; every
# ECR and SageMaker call goes to the target.
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "dp:native", "plane:data")
def run(ctx) -> None:
    """UpdateEndpoint to a new EndpointConfig is a blue/green cutover, not a config swap: the old
    variant keeps serving every request until traffic flips, no invocation fails during the
    update, and the served-variant sequence never flaps back to blue after green appears."""
    require_tools("docker", "aws")
    image_uri = _build_and_push_echo_image(ctx)
    role_arn = _create_execution_role(ctx)
    model_name = _create_model(ctx, image_uri, role_arn)

    blue_config = _create_config(ctx, model_name, "BlueVariant")
    green_config = _create_config(ctx, model_name, "GreenVariant")

    sm = ctx.client("sagemaker")
    smr = ctx.client("sagemaker-runtime")
    endpoint_name = _create_endpoint(ctx, blue_config)

    # ---- Positive control: the endpoint serves Blue before any update is attempted. Without it,
    # "Blue served during the update" cannot be told from "Blue is the only thing that ever works".
    baseline = smr.invoke_endpoint(
        EndpointName=endpoint_name, Body=b"baseline", ContentType="application/octet-stream"
    )
    baseline_variant = baseline["InvokedProductionVariant"]
    baseline_body = baseline["Body"].read()
    assert baseline_variant == "BlueVariant", (
        f"before the update the endpoint must be served by its only variant: expected "
        f"InvokedProductionVariant='BlueVariant', got {baseline_variant!r}"
    )
    assert baseline_body == b"baseline", (
        f"the container must echo the payload before the update: expected b'baseline', got "
        f"{baseline_body!r}"
    )

    # ---- The mutation. No DeploymentConfig is supplied, so the documented default applies:
    # blue/green with all-at-once traffic shifting.
    sm.update_endpoint(EndpointName=endpoint_name, EndpointConfigName=green_config)

    served_sequence: list[str] = []
    failures: list[str] = []
    statuses_seen: set[str] = set()
    deadline = time.monotonic() + _UPDATE_TIMEOUT_S
    reached_in_service = False
    while time.monotonic() < deadline:
        desc = sm.describe_endpoint(EndpointName=endpoint_name)
        status = desc["EndpointStatus"]
        statuses_seen.add(status)
        if status in ("Failed", "UpdateRollbackFailed", "OutOfService"):
            raise AssertionError(
                f"endpoint {endpoint_name} went to {status} during a blue/green update: "
                f"{desc.get('FailureReason')}"
            )
        # Every probe during the window must be served. A failure here is the availability
        # violation, collected rather than swallowed so the count can be asserted exactly.
        try:
            resp = smr.invoke_endpoint(
                EndpointName=endpoint_name,
                Body=b"during-update",
                ContentType="application/octet-stream",
            )
        except ClientError as exc:
            failures.append(f"[{status}] {exc.response['Error']['Code']}: {exc}")
        else:
            served_sequence.append(resp["InvokedProductionVariant"])
            echoed = resp["Body"].read()
            assert echoed == b"during-update", (
                f"a request served mid-update must still return the container's own bytes: "
                f"expected b'during-update', got {echoed!r} (status {status}, served by "
                f"{served_sequence[-1]!r})"
            )
        if status == "InService" and served_sequence and served_sequence[-1] == "GreenVariant":
            reached_in_service = True
            break
        time.sleep(2)

    if not reached_in_service:
        raise AssertionError(
            f"the endpoint did not reach InService serving GreenVariant within "
            f"{_UPDATE_TIMEOUT_S}s; statuses seen {sorted(statuses_seen)}, served sequence "
            f"{_runs(served_sequence)}, {len(failures)} failed invocations: {failures[:3]}"
        )

    # (1) Availability across the cutover. Exact count, not a ratio.
    assert failures == [], (
        f"a blue/green update must not drop a single request: {len(failures)} of "
        f"{len(failures) + len(served_sequence)} invocations failed; first three: {failures[:3]}"
    )

    # (2) No variant name the endpoint never declared.
    unexpected = set(served_sequence) - {"BlueVariant", "GreenVariant"}
    assert not unexpected, (
        f"InvokedProductionVariant named variants neither config declares: {unexpected}; "
        f"sequence {_runs(served_sequence)}"
    )

    # (3) The OLD fleet served at least one request after UpdateEndpoint returned. A target
    # that swaps configs atomically has no old-fleet phase and fails here.
    assert served_sequence[0] == "BlueVariant", (
        f"the first request after UpdateEndpoint returned must still be served by the OLD fleet "
        f"(documented: 'SageMaker creates a new fleet during the deployment while maintaining the "
        f"old fleet'); got {served_sequence[0]!r}. Sequence {_runs(served_sequence)}, statuses "
        f"{sorted(statuses_seen)}"
    )

    # (4) A cutover, not a blend -- monotone, never flapping back to blue.
    blue_after_green = [
        i for i, v in enumerate(served_sequence)
        if v == "BlueVariant" and "GreenVariant" in served_sequence[:i]
    ]
    assert not blue_after_green, (
        f"traffic must not return to the old variant once the cutover has happened: BlueVariant "
        f"served at indices {blue_after_green} after GreenVariant first appeared. Sequence "
        f"{_runs(served_sequence)}"
    )

    # (5) B1 terminal read: an independent DescribeEndpoint, a different operation than both the
    # mutation and the data-plane probe, must agree the new config is the live one.
    final = sm.describe_endpoint(EndpointName=endpoint_name)
    assert final["EndpointStatus"] == "InService", (
        f"expected EndpointStatus='InService' after the cutover, got "
        f"{final['EndpointStatus']!r}: {final.get('FailureReason')}"
    )
    assert final["EndpointConfigName"] == green_config, (
        f"expected the live EndpointConfigName to be the new config {green_config!r}, got "
        f"{final['EndpointConfigName']!r}"
    )
    final_variants = [v["VariantName"] for v in final["ProductionVariants"]]
    assert final_variants == ["GreenVariant"], (
        f"after the cutover the old fleet must be gone: expected ProductionVariants "
        f"['GreenVariant'], got {final_variants}"
    )


# ===== helpers (self-contained) =====
import json  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import urllib.parse  # noqa: E402
from pathlib import Path  # noqa: E402

from botocore.exceptions import ClientError  # noqa: E402

from fidelity_tests_runner import require_tools  # noqa: E402

#: Single-variant endpoint provisioning.
_ENDPOINT_TIMEOUT_S = 720.0
#: The blue/green update window, during which the invoke loop runs.
_UPDATE_TIMEOUT_S = 540.0
#: docker build + ECR push.
_BUILD_TIMEOUT_S = 360.0
#: Bounded window for IAM role propagation to SageMaker. A retry, never a bare sleep.
_IAM_PROPAGATION_TIMEOUT_S = 120.0

_APP_PY_SOURCE = r'''
import http.server
import socketserver


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/ping" else 404)
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length else b""
        self.send_response(200)
        self.send_header("Content-Type", self.headers.get("Content-Type", "application/octet-stream"))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


class ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    ThreadingServer(("0.0.0.0", 8080), Handler).serve_forever()
'''

_DOCKERFILE_SOURCE = """FROM python:3.11-slim
COPY app.py /app.py
EXPOSE 8080
ENTRYPOINT ["python", "/app.py"]
"""


def _runs(seq: list[str]) -> str:
    """Run-length summary of the served-variant sequence, so the 300-char detail line that
    reaches an emulator report carries the SHAPE of the cutover rather than 60 repeated names."""
    runs: list[list] = []
    for v in seq:
        if runs and runs[-1][0] == v:
            runs[-1][1] += 1
        else:
            runs.append([v, 1])
    return " -> ".join(f"{v}x{n}" for v, n in runs) if runs else "<no successful invocation>"


def _run_cmd(cmd, env, cwd=None, input_text=None, timeout_s=_BUILD_TIMEOUT_S):
    proc = subprocess.run(
        cmd, env=env, cwd=cwd, input=input_text,
        capture_output=True, text=True, timeout=timeout_s,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"command failed: {' '.join(cmd)} (rc={proc.returncode})\n"
            f"stdout={proc.stdout[-800:]}\nstderr={proc.stderr[-800:]}"
        )
    return proc.stdout


def _build_and_push_echo_image(ctx) -> str:
    env = ctx.subprocess_env()
    ecr = ctx.client("ecr")
    repo_name = ctx.unique_name("sim2real-smbg-echo-").lower()
    created = ecr.create_repository(
        repositoryName=repo_name,
        tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=repo_name, force=True))
    repo_uri = created["repository"]["repositoryUri"]
    # The registry host is the one the target published; ctx.endpoint_url keeps it on the target.
    registry = urllib.parse.urlsplit(ctx.endpoint_url(repo_uri.split("/")[0])).netloc
    image_uri = f"{registry}/{repo_uri.split('/', 1)[1]}:latest"
    with tempfile.TemporaryDirectory() as build_dir:
        build_path = Path(build_dir)
        (build_path / "Dockerfile").write_text(_DOCKERFILE_SOURCE)
        (build_path / "app.py").write_text(_APP_PY_SOURCE)
        _run_cmd(["docker", "build", "-t", image_uri, "."], env=env, cwd=build_dir)
        password = _run_cmd(
            ["aws", "ecr", "get-login-password", "--region", ctx.region], env=env
        ).strip()
        _run_cmd(
            ["docker", "login", "--username", "AWS", "--password-stdin", registry],
            env=env, input_text=password,
        )
        _run_cmd(["docker", "push", image_uri], env=env)
    return image_uri


def _create_execution_role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-smbg-role-")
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
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    policy_arn = "arn:aws:iam::aws:policy/AmazonSageMakerFullAccess"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=policy_arn))
    return iam.get_role(RoleName=role_name)["Role"]["Arn"]


def _create_model(ctx, image_uri: str, role_arn: str) -> str:
    """CreateModel is the FIRST call that asks SageMaker to assume role_arn, so it -- not
    CreateEndpoint -- is where IAM's propagation delay actually bites. A retry, never a bare
    sleep, mirroring the one _create_endpoint already carries for the same window."""
    sm = ctx.client("sagemaker")
    model_name = ctx.unique_name("sim2real-smbg-model-")
    deadline = time.monotonic() + _IAM_PROPAGATION_TIMEOUT_S
    while True:
        try:
            sm.create_model(
                ModelName=model_name,
                PrimaryContainer={"Image": image_uri},
                ExecutionRoleArn=role_arn,
                Tags=[{"Key": "sim2real-check", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            msg = str(exc)
            transient = (
                "is invalid" in msg or "cannot be assumed" in msg or "not authorized" in msg
            )
            if not transient or time.monotonic() >= deadline:
                raise AssertionError(
                    f"CreateModel did not succeed within {_IAM_PROPAGATION_TIMEOUT_S}s of role "
                    f"creation; last error: {exc}"
                ) from exc
            time.sleep(5)
    ctx.on_cleanup(lambda: sm.delete_model(ModelName=model_name))
    return model_name


def _create_config(ctx, model_name: str, variant_name: str) -> str:
    """Two configs differing ONLY in VariantName, so InvokedProductionVariant is a free label for
    which fleet answered."""
    sm = ctx.client("sagemaker")
    config_name = ctx.unique_name(f"sim2real-smbg-{variant_name.lower()}-")
    sm.create_endpoint_config(
        EndpointConfigName=config_name,
        ProductionVariants=[{
            "VariantName": variant_name,
            "ModelName": model_name,
            "InitialInstanceCount": 1,
            "InstanceType": "ml.m5.large",
            "InitialVariantWeight": 1.0,
        }],
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: sm.delete_endpoint_config(EndpointConfigName=config_name))
    return config_name


def _create_endpoint(ctx, config_name: str) -> str:
    sm = ctx.client("sagemaker")
    endpoint_name = ctx.unique_name("sim2real-smbg-ep-")
    deadline = time.monotonic() + _IAM_PROPAGATION_TIMEOUT_S
    while True:
        try:
            sm.create_endpoint(
                EndpointName=endpoint_name,
                EndpointConfigName=config_name,
                Tags=[{"Key": "sim2real-check", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            msg = str(exc)
            transient = (
                "AccessDenied" in msg or "cannot be assumed" in msg or "not authorized" in msg
            )
            if not transient or time.monotonic() >= deadline:
                raise AssertionError(
                    f"CreateEndpoint did not succeed within {_IAM_PROPAGATION_TIMEOUT_S}s of role "
                    f"creation; last error: {exc}"
                ) from exc
            time.sleep(5)
    ctx.on_cleanup(lambda: sm.delete_endpoint(EndpointName=endpoint_name))

    deadline = time.monotonic() + _ENDPOINT_TIMEOUT_S
    last = None
    while time.monotonic() < deadline:
        last = sm.describe_endpoint(EndpointName=endpoint_name)
        if last["EndpointStatus"] == "InService":
            return endpoint_name
        if last["EndpointStatus"] in ("Failed", "OutOfService", "UpdateRollbackFailed"):
            raise AssertionError(
                f"endpoint {endpoint_name} reached terminal-bad status "
                f"{last['EndpointStatus']}: {last.get('FailureReason')}"
            )
        time.sleep(2)
    raise AssertionError(
        f"endpoint {endpoint_name} did not reach InService within {_ENDPOINT_TIMEOUT_S}s; last "
        f"status {last['EndpointStatus'] if last else 'unknown'}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
