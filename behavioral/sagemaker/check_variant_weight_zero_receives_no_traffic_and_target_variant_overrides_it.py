"""variant-weight-zero-receives-no-traffic-and-target-variant-overrides-it."""
from __future__ import annotations

import collections

from behavioral_harness import tags

CHECK = "variant-weight-zero-receives-no-traffic-and-target-variant-overrides-it"
GROUP = "data-plane"
SERVICES = ["sagemaker"]

#: Un-targeted invocations per leg. The expected split is exact (0 for a zero-weight variant),
#: so this is a cost choice rather than a confidence interval.
N_PROBES = 40

#: Real AWS refuses a two-variant SERVERLESS config; each variant is
#: therefore a single real instance. ml.m5.large can have 0 default hosting quota
#: (ResourceLimitExceeded, 0/0 Instances). ml.t2.medium is a deprecated instance family
#: on real AWS ("Deprecated instance type \"T2\"" from CreateEndpointConfig), and ml.t3.* is not
#: even a member of com.amazonaws.sagemaker#ProductionVariantInstanceType. ml.c5.large is.
_INSTANCE_TYPE = "ml.c5.large"


# The local docker daemon pulls the base image (python:3.11-slim from Docker Hub) itself; every
# ECR and SageMaker call goes to the target.
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "dp:native", "plane:data")
def run(ctx) -> None:
    """A weight-0 ProductionVariant receives none of the un-targeted traffic, TargetVariant still reaches
    it, and UpdateEndpointWeightsAndCapacities moves the split at runtime, proven by counting
    InvokedProductionVariant before and after the flip.
    """
    require_tools("docker", "aws")
    image_uri = _build_and_push_echo_image(ctx)
    role_arn = _create_execution_role(ctx)

    # VariantB is deployed and healthy but weighted 0: it must be reachable by name and
    # unreachable by weight. That pair is the whole point.
    variants = [
        {
            "VariantName": "WeightedOne",
            "InitialInstanceCount": 1,
            "InstanceType": _INSTANCE_TYPE,
            "InitialVariantWeight": 1.0,
        },
        {
            "VariantName": "WeightedZero",
            "InitialInstanceCount": 1,
            "InstanceType": _INSTANCE_TYPE,
            "InitialVariantWeight": 0.0,
        },
    ]
    endpoint_name = _deploy_endpoint(ctx, image_uri, role_arn, variants)

    smr = ctx.client("sagemaker-runtime")

    # ---- Positive control: BOTH variants are live and individually addressable. Without this,
    # "WeightedZero got 0 requests" is indistinguishable from "WeightedZero never deployed".
    for name in ("WeightedOne", "WeightedZero"):
        resp = smr.invoke_endpoint(
            EndpointName=endpoint_name,
            Body=b"targeted-probe",
            ContentType="application/octet-stream",
            TargetVariant=name,
        )
        served = resp["InvokedProductionVariant"]
        body = resp["Body"].read()
        assert served == name, (
            f"TargetVariant={name} must be served by that exact variant (this is also the "
            f"override of its weight): expected InvokedProductionVariant={name!r}, got {served!r}"
        )
        assert body == b"targeted-probe", (
            f"variant {name} must echo the request body; expected b'targeted-probe', got {body!r}"
        )

    # ---- Leg 1: the documented ratio. share(WeightedZero) = 0.0 / (1.0 + 0.0) = 0.
    before = _count_served_variants(smr, endpoint_name, N_PROBES)
    assert before.get("WeightedZero", 0) == 0, (
        f"a variant with InitialVariantWeight=0.0 must receive ZERO un-targeted invocations "
        f"(documented share = 0.0/(1.0+0.0) = 0); got {before['WeightedZero']} of {N_PROBES}. "
        f"Full split: {dict(before)}"
    )
    assert before.get("WeightedOne", 0) == N_PROBES, (
        f"all un-targeted traffic must land on the only non-zero-weight variant: expected "
        f"WeightedOne={N_PROBES}, got {before.get('WeightedOne', 0)}. Full split: {dict(before)}"
    )

    # ---- Leg 2: the split is live state, not create-time configuration. Flip it.
    sm = ctx.client("sagemaker")
    sm.update_endpoint_weights_and_capacities(
        EndpointName=endpoint_name,
        DesiredWeightsAndCapacities=[
            {"VariantName": "WeightedOne", "DesiredWeight": 0.0},
            {"VariantName": "WeightedZero", "DesiredWeight": 1.0},
        ],
    )
    # The terminal read of the mutation is DescribeEndpoint, a different operation.
    weights = _wait_for_current_weights(
        ctx, endpoint_name, {"WeightedOne": 0.0, "WeightedZero": 1.0}
    )
    assert weights == {"WeightedOne": 0.0, "WeightedZero": 1.0}, (
        f"DescribeEndpoint must report the flipped CurrentWeight per variant: expected "
        f"{{'WeightedOne': 0.0, 'WeightedZero': 1.0}}, got {weights}"
    )

    # ---- Leg 3: the flip is enforced on the data plane, exactly inverted.
    after = _count_served_variants(smr, endpoint_name, N_PROBES)
    assert after.get("WeightedOne", 0) == 0, (
        f"after the flip the now-zero-weight variant must receive ZERO un-targeted invocations: "
        f"got WeightedOne={after.get('WeightedOne', 0)} of {N_PROBES}. Full split: {dict(after)}"
    )
    assert after.get("WeightedZero", 0) == N_PROBES, (
        f"after the flip all un-targeted traffic must land on WeightedZero: expected "
        f"{N_PROBES}, got {after.get('WeightedZero', 0)}. Full split: {dict(after)}"
    )
    assert dict(before) != dict(after), (
        f"the traffic split must have MOVED as a result of UpdateEndpointWeightsAndCapacities; "
        f"before={dict(before)} after={dict(after)} are identical, so nothing was enforced"
    )

    # ---- Leg 4: the override still works in the inverted direction, so leg 3 is not "WeightedOne
    # died". This is the terminal assertion and it is a read at the data plane through a different
    # operation shape (targeted, not weighted) than the mutation.
    final = smr.invoke_endpoint(
        EndpointName=endpoint_name,
        Body=b"override-after-flip",
        ContentType="application/octet-stream",
        TargetVariant="WeightedOne",
    )
    final_served = final["InvokedProductionVariant"]
    final_body = final["Body"].read()
    assert final_served == "WeightedOne", (
        f"TargetVariant must override a zero weight after the flip too: expected "
        f"InvokedProductionVariant='WeightedOne', got {final_served!r}"
    )
    assert final_body == b"override-after-flip", (
        f"the zero-weight variant must still serve real bytes when addressed by name: expected "
        f"b'override-after-flip', got {final_body!r}"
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

#: Two-variant ml.m5.large endpoint provisioning (real AWS refuses a two-variant serverless config).
_ENDPOINT_TIMEOUT_S = 900.0
#: Weight convergence after UpdateEndpointWeightsAndCapacities, which settles well inside this.
_WEIGHT_UPDATE_TIMEOUT_S = 300.0
#: docker build + ECR push.
_BUILD_TIMEOUT_S = 420.0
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
        content_type = self.headers.get("Content-Type", "application/octet-stream")
        self.send_response(200)
        self.send_header("Content-Type", content_type)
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
    """A real inference container in the account's own ECR. SageMaker hosting will not pull from
    a public registry, so the image has to be built and pushed inside the check."""
    env = ctx.subprocess_env()
    ecr = ctx.client("ecr")
    repo_name = ctx.unique_name("sim2real-smwt-echo-").lower()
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
    role_name = ctx.unique_name("sim2real-smwt-role-")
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


def _call_with_role_retry(op_name: str, call) -> None:
    """A freshly created role is not immediately assumable by SageMaker. CreateModel validates the
    trust relationship immediately (surfacing as ValidationException: "... is invalid. Please
    ensure that the role exists and that its trust relationship policy allows the action
    sts:AssumeRole ..."), and CreateEndpoint separately assumes it (AccessDenied / "cannot be
    assumed" / "not authorized"). Bounded retry with a deadline on exactly that class of error,
    raising on timeout -- not an unconditional sleep."""
    deadline = time.monotonic() + _IAM_PROPAGATION_TIMEOUT_S
    last = None
    while True:
        try:
            call()
            return
        except ClientError as exc:
            last = exc
            msg = str(exc)
            transient = (
                "AccessDenied" in msg
                or "cannot be assumed" in msg
                or "not authorized" in msg
                or ("AssumeRole" in msg and "is invalid" in msg)
            )
            if not transient or time.monotonic() >= deadline:
                raise AssertionError(
                    f"{op_name} did not succeed within {_IAM_PROPAGATION_TIMEOUT_S}s of role "
                    f"creation; last error: {last}"
                ) from exc
            time.sleep(5)


def _deploy_endpoint(ctx, image_uri: str, role_arn: str, variants: list[dict]) -> str:
    sm = ctx.client("sagemaker")
    model_name = ctx.unique_name("sim2real-smwt-model-")
    _call_with_role_retry(
        "CreateModel",
        lambda: sm.create_model(
            ModelName=model_name,
            PrimaryContainer={"Image": image_uri},
            ExecutionRoleArn=role_arn,
            Tags=[{"Key": "sim2real-check", "Value": CHECK}],
        ),
    )
    ctx.on_cleanup(lambda: sm.delete_model(ModelName=model_name))
    for v in variants:
        v.setdefault("ModelName", model_name)
    config_name = ctx.unique_name("sim2real-smwt-cfg-")
    sm.create_endpoint_config(
        EndpointConfigName=config_name,
        ProductionVariants=variants,
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: sm.delete_endpoint_config(EndpointConfigName=config_name))

    # This is where a refusal of InitialVariantWeight=0.0 would surface.
    stored = sm.describe_endpoint_config(EndpointConfigName=config_name)
    stored_weights = {
        v["VariantName"]: v.get("InitialVariantWeight") for v in stored["ProductionVariants"]
    }
    assert stored_weights == {"WeightedOne": 1.0, "WeightedZero": 0.0}, (
        f"the endpoint config must store the declared weights verbatim (including 0.0): expected "
        f"{{'WeightedOne': 1.0, 'WeightedZero': 0.0}}, got {stored_weights}"
    )
    stored_instance_types = {
        v["VariantName"]: v.get("InstanceType") for v in stored["ProductionVariants"]
    }
    assert stored_instance_types == {
        "WeightedOne": _INSTANCE_TYPE, "WeightedZero": _INSTANCE_TYPE,
    }, (
        f"both variants must be stored with InstanceType={_INSTANCE_TYPE!r}: got "
        f"{stored_instance_types}"
    )

    endpoint_name = ctx.unique_name("sim2real-smwt-ep-")
    _call_with_role_retry(
        "CreateEndpoint",
        lambda: sm.create_endpoint(
            EndpointName=endpoint_name,
            EndpointConfigName=config_name,
            Tags=[{"Key": "sim2real-check", "Value": CHECK}],
        ),
    )
    ctx.on_cleanup(lambda: sm.delete_endpoint(EndpointName=endpoint_name))
    _wait_for_in_service(ctx, endpoint_name, _ENDPOINT_TIMEOUT_S)
    return endpoint_name


def _wait_for_in_service(ctx, endpoint_name: str, timeout_s: float) -> dict:
    """Poll until InService. Raises on Failed and on timeout; the terminal set deliberately does
    not admit Failed, so a broken deployment cannot be read as 'done'."""
    sm = ctx.client("sagemaker")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = sm.describe_endpoint(EndpointName=endpoint_name)
        status = last["EndpointStatus"]
        if status == "InService":
            return last
        if status in ("Failed", "OutOfService", "UpdateRollbackFailed"):
            raise AssertionError(
                f"endpoint {endpoint_name} reached terminal-bad status {status}: "
                f"{last.get('FailureReason')}"
            )
        time.sleep(2)
    raise AssertionError(
        f"endpoint {endpoint_name} did not reach InService within {timeout_s}s; last status "
        f"{last['EndpointStatus'] if last else 'unknown'}"
    )


def _wait_for_current_weights(ctx, endpoint_name: str, expected: dict) -> dict:
    """Wait for DescribeEndpoint to report CurrentWeight == the requested DesiredWeight for every
    named variant AND the endpoint back InService. Raises on timeout."""
    sm = ctx.client("sagemaker")
    deadline = time.monotonic() + _WEIGHT_UPDATE_TIMEOUT_S
    observed: dict = {}
    last_status = None
    while time.monotonic() < deadline:
        desc = sm.describe_endpoint(EndpointName=endpoint_name)
        last_status = desc["EndpointStatus"]
        if last_status in ("Failed", "UpdateRollbackFailed", "OutOfService"):
            raise AssertionError(
                f"endpoint {endpoint_name} went to {last_status} during the weight update: "
                f"{desc.get('FailureReason')}"
            )
        observed = {
            v["VariantName"]: v["CurrentWeight"] for v in desc["ProductionVariants"]
        }
        if last_status == "InService" and observed == expected:
            return observed
        time.sleep(2)
    raise AssertionError(
        f"CurrentWeight did not converge to {expected} within {_WEIGHT_UPDATE_TIMEOUT_S}s; "
        f"last status {last_status}, last weights {observed}"
    )


def _count_served_variants(smr, endpoint_name: str, n: int) -> collections.Counter:
    """The independent side-channel: SageMaker itself names the variant that served each
    request, so the weighted split is countable without touching the container."""
    counts: collections.Counter = collections.Counter()
    for i in range(n):
        resp = smr.invoke_endpoint(
            EndpointName=endpoint_name,
            Body=f"weighted-probe-{i}".encode(),
            ContentType="application/octet-stream",
        )
        served = resp["InvokedProductionVariant"]
        echoed = resp["Body"].read()
        assert echoed == f"weighted-probe-{i}".encode(), (
            f"probe {i} must be echoed by whichever variant served it: expected "
            f"{f'weighted-probe-{i}'.encode()!r}, got {echoed!r} (served by {served!r})"
        )
        counts[served] += 1
    # NOT a count of the loop's own iterations (that could not fail): the assertion is that every
    # name SageMaker reported is one of the two variants actually declared.
    unexpected = set(counts) - {"WeightedOne", "WeightedZero"}
    assert not unexpected, (
        f"InvokedProductionVariant named a variant this endpoint does not have: {unexpected}; "
        f"declared {{'WeightedOne', 'WeightedZero'}}, full split {dict(counts)}"
    )
    return counts


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
