"""retain-all-variant-properties-keeps-weight-while-excluded-property-is-overridden."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "retain-all-variant-properties-keeps-weight-while-excluded-property-is-overridden"
GROUP = "state-machine"
SERVICES = ["sagemaker"]

#: The live weight the update must PRESERVE. Deliberately not 1.0 and not the new config's value,
#: so "retained" and "taken from the new config" are distinguishable.
_LIVE_WEIGHT = 4.0
#: The weight the NEW config declares. Retention must beat it.
_NEW_CONFIG_WEIGHT = 1.0
#: Instance counts. The old fleet is larger, so the excluded property's override is observable as
#: a scale-DOWN rather than as "nothing changed".
_LIVE_INSTANCE_COUNT = 2
_NEW_CONFIG_INSTANCE_COUNT = 1


# The local docker daemon pulls the base image (python:3.11-slim from Docker Hub) itself; every
# ECR and SageMaker call goes to the target.
@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "dp:native", "plane:control", "plane:data")
def run(ctx) -> None:
    """With RetainAllVariantProperties=True one UpdateEndpoint keeps the live DesiredWeight over the new
    config's InitialVariantWeight while the property named in ExcludeRetainedVariantProperties comes
    FROM the new config: always-retain and never-retain each fail a different assertion.
    """
    require_tools("docker", "aws")
    image_uri = _build_and_push_echo_image(ctx)
    role_arn = _create_execution_role(ctx)
    model_name = _create_model(ctx, image_uri, role_arn)

    # Both configs declare the SAME VariantName; that is what retention keys on.
    old_config = _create_config(ctx, model_name, _LIVE_WEIGHT, _LIVE_INSTANCE_COUNT)
    new_config = _create_config(ctx, model_name, _NEW_CONFIG_WEIGHT, _NEW_CONFIG_INSTANCE_COUNT)
    assert old_config != new_config, (
        f"the two endpoint configs must be distinct resources; both came back as {old_config!r}"
    )

    sm = ctx.client("sagemaker")
    endpoint_name = _create_endpoint(ctx, old_config)

    # ---- Positive control / baseline: the OLD config's properties are genuinely live. Without
    # this, "weight is 4.0 after the update" cannot be told from "weight was never applied at all".
    before = _variant_summary(sm, endpoint_name)
    assert before["CurrentWeight"] == _LIVE_WEIGHT, (
        f"baseline: the live CurrentWeight must be the old config's InitialVariantWeight: "
        f"expected {_LIVE_WEIGHT}, got {before['CurrentWeight']}"
    )
    assert before["CurrentInstanceCount"] == _LIVE_INSTANCE_COUNT, (
        f"baseline: the live CurrentInstanceCount must be the old config's InitialInstanceCount: "
        f"expected {_LIVE_INSTANCE_COUNT}, got {before['CurrentInstanceCount']}"
    )

    # ---- The single mutation carrying both arms.
    sm.update_endpoint(
        EndpointName=endpoint_name,
        EndpointConfigName=new_config,
        RetainAllVariantProperties=True,
        ExcludeRetainedVariantProperties=[{"VariantPropertyType": "DesiredInstanceCount"}],
    )

    # The terminal read is DescribeEndpoint -- a different operation than UpdateEndpoint --
    # polled until the endpoint is InService on the NEW config and its variant properties have
    # stopped moving. The predicate is value-independent on purpose (see _wait_for_settled_variant).
    after = _wait_for_settled_variant(ctx, endpoint_name, expect_config=new_config)

    # Arm A (retention): a target that ignores RetainAllVariantProperties applies the new config's
    # weight and lands on _NEW_CONFIG_WEIGHT here.
    assert after["CurrentWeight"] == _LIVE_WEIGHT, (
        f"RetainAllVariantProperties=True must PRESERVE the live weight across the config change: "
        f"expected CurrentWeight={_LIVE_WEIGHT} (retained), got {after['CurrentWeight']} "
        f"(the new config declares {_NEW_CONFIG_WEIGHT}, so this value means retention was ignored)"
    )

    # Arm B (the exclusion): a target that retains EVERYTHING lands on _LIVE_INSTANCE_COUNT here.
    assert after["CurrentInstanceCount"] == _NEW_CONFIG_INSTANCE_COUNT, (
        f"the property named in ExcludeRetainedVariantProperties must be taken FROM the new "
        f"config: expected CurrentInstanceCount={_NEW_CONFIG_INSTANCE_COUNT}, got "
        f"{after['CurrentInstanceCount']} (the live value was {_LIVE_INSTANCE_COUNT}, so this "
        f"value means the exclusion was ignored)"
    )

    # The two arms must have moved in OPPOSITE directions -- that is the whole discrimination, and
    # asserting it explicitly rules out a target that happened to leave everything alone.
    assert after["CurrentWeight"] == before["CurrentWeight"], (
        f"the retained property must be unchanged: before {before['CurrentWeight']}, after "
        f"{after['CurrentWeight']}"
    )
    assert after["CurrentInstanceCount"] != before["CurrentInstanceCount"], (
        f"the excluded property must have CHANGED to the new config's value: it is still "
        f"{after['CurrentInstanceCount']}, the same as before the update"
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

_VARIANT_NAME = "AllTraffic"
#: 2-instance endpoint provisioning.
_ENDPOINT_TIMEOUT_S = 720.0
#: Config-change update plus property convergence.
_UPDATE_TIMEOUT_S = 480.0
#: docker build + ECR push.
_BUILD_TIMEOUT_S = 360.0
#: Bounded window for IAM role propagation to SageMaker. A retry, never a bare sleep.
_IAM_PROPAGATION_TIMEOUT_S = 120.0
#: Freeze detector: consecutive identical variant readings (a 20 s span) that mean "stopped moving".
_FREEZE_READS = 11
_FREEZE_INTERVAL_S = 2.0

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
        self.send_header("Content-Type", "application/octet-stream")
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
    """SageMaker hosting will not pull an inference image from a public registry, so a minimal
    /ping + /invocations container is built and pushed to the account's own ECR in-check."""
    env = ctx.subprocess_env()
    ecr = ctx.client("ecr")
    repo_name = ctx.unique_name("sim2real-smrv-echo-").lower()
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
    role_name = ctx.unique_name("sim2real-smrv-role-")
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
    """CreateModel is the FIRST call that hands the just-created role to SageMaker, and it
    validates the role's trust policy synchronously -- so IAM propagation delay surfaces here,
    not only at CreateEndpoint. Bounded retry, never a bare sleep (same shape as
    _create_endpoint's)."""
    sm = ctx.client("sagemaker")
    model_name = ctx.unique_name("sim2real-smrv-model-")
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


def _create_config(ctx, model_name: str, weight: float, instances: int) -> str:
    sm = ctx.client("sagemaker")
    config_name = ctx.unique_name("sim2real-smrv-cfg-")
    sm.create_endpoint_config(
        EndpointConfigName=config_name,
        ProductionVariants=[{
            "VariantName": _VARIANT_NAME,
            "ModelName": model_name,
            "InitialInstanceCount": instances,
            "InstanceType": "ml.m5.large",
            "InitialVariantWeight": weight,
        }],
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: sm.delete_endpoint_config(EndpointConfigName=config_name))
    stored = sm.describe_endpoint_config(EndpointConfigName=config_name)["ProductionVariants"][0]
    assert stored["InitialVariantWeight"] == weight, (
        f"config {config_name} must store InitialVariantWeight={weight}, got "
        f"{stored['InitialVariantWeight']}"
    )
    assert stored["InitialInstanceCount"] == instances, (
        f"config {config_name} must store InitialInstanceCount={instances}, got "
        f"{stored['InitialInstanceCount']}"
    )
    return config_name


def _create_endpoint(ctx, config_name: str) -> str:
    sm = ctx.client("sagemaker")
    endpoint_name = ctx.unique_name("sim2real-smrv-ep-")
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


def _variant_summary(sm, endpoint_name: str) -> dict:
    """The single ProductionVariantSummary, hard-subscripted so a target that returns an empty
    list fails loudly rather than degrading to zero assertions."""
    desc = sm.describe_endpoint(EndpointName=endpoint_name)
    variants = desc["ProductionVariants"]
    assert len(variants) == 1, (
        f"expected exactly one production variant on {endpoint_name}, got "
        f"{[v.get('VariantName') for v in variants]}"
    )
    assert variants[0]["VariantName"] == _VARIANT_NAME, (
        f"expected the variant to be named {_VARIANT_NAME!r}, got {variants[0]['VariantName']!r}"
    )
    return variants[0]


def _wait_for_settled_variant(ctx, endpoint_name: str, *, expect_config: str) -> dict:
    """Poll until the endpoint is InService on *expect_config* and its variant properties have
    STOPPED MOVING, then return the settled summary.

    The convergence predicate deliberately does NOT mention the values this check grades: it is a
    freeze detector -- _FREEZE_READS consecutive readings, _FREEZE_INTERVAL_S apart, that
    report the identical (CurrentWeight, CurrentInstanceCount) pair. If the predicate named the
    expected values, the caller's assertions could not fail because the poll would only ever
    return the answer they check for. Raises on timeout and on a terminal-bad status; the terminal
    set never admits a failure value."""
    sm = ctx.client("sagemaker")
    deadline = time.monotonic() + _UPDATE_TIMEOUT_S
    last = None
    streak: list[tuple] = []
    while time.monotonic() < deadline:
        desc = sm.describe_endpoint(EndpointName=endpoint_name)
        status = desc["EndpointStatus"]
        if status in ("Failed", "UpdateRollbackFailed", "OutOfService"):
            raise AssertionError(
                f"endpoint {endpoint_name} went to {status} during the retain-properties update: "
                f"{desc.get('FailureReason')}"
            )
        if status == "InService" and desc["EndpointConfigName"] == expect_config:
            last = _variant_summary(sm, endpoint_name)
            reading = (last["CurrentWeight"], last["CurrentInstanceCount"])
            streak = streak + [reading] if (not streak or streak[-1] == reading) else [reading]
            if len(streak) >= _FREEZE_READS:
                return last
        else:
            streak = []
        time.sleep(_FREEZE_INTERVAL_S)
    raise AssertionError(
        f"endpoint {endpoint_name} did not settle InService on config {expect_config} with "
        f"{_FREEZE_READS} identical consecutive variant readings within {_UPDATE_TIMEOUT_S}s; "
        f"last summary weight/instances "
        f"{(last['CurrentWeight'], last['CurrentInstanceCount']) if last else None}, "
        f"streak {streak}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
