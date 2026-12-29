"""create-function-on-a-runtime-past-its-block-dates-rejected."""
from __future__ import annotations

import base64
import io
import json
import secrets
import shutil
import subprocess
import tempfile
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "create-function-on-a-runtime-past-its-block-dates-rejected"
GROUP = "customer-managed-runtimes"
SERVICES = ["lambda"]

# The Lambda OS-only base image, pinned by digest.
_BASE_IMAGE = (
    "public.ecr.aws/lambda/provided:al2023"
    "@sha256:22bf663c42c601e43a2bbf21f0f73710494e23447c391fa695908296dc6c9f54"
)
# A minimal runtime interface client: it answers every event with the function's marker file.
_BOOTSTRAP = r"""#!/bin/sh
set -eu
base="http://${AWS_LAMBDA_RUNTIME_API}/2018-06-01/runtime/invocation"
while true; do
  head_file=$(mktemp)
  event=$(curl -sS -D "$head_file" "$base/next")
  req=$(grep -i '^Lambda-Runtime-Aws-Request-Id:' "$head_file" | cut -d: -f2 | tr -d '[:space:]')
  inv=$(grep -i '^Lambda-Runtime-Invocation-Id:' "$head_file" | cut -d: -f2 | tr -d '[:space:]' || true)
  rm -f "$head_file"
  marker=$(cat "$LAMBDA_TASK_ROOT/marker.txt")
  printf '{"marker":"%s","event":%s}' "$marker" "$event" > /tmp/reply.json
  curl -sS -X POST "$base/$req/response" --data-binary @/tmp/reply.json \
    ${inv:+-H "Lambda-Runtime-Invocation-Id: $inv"} > /dev/null
done
"""
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_ALIAS = "live"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _until(ctx, read, ok, *, cap_s: float, what: str):
    """Poll ``read()`` every 2 s until ``ok`` holds for it; raise with the last value otherwise."""
    stop = time.monotonic() + _cap(ctx, cap_s)
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"timed out waiting for {what}; last read {got!r}")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _docker(ctx, env, args, *, cap_s: float, feed: str | None = None) -> None:
    done = subprocess.run(["docker", *args], env=env, input=feed, capture_output=True,
                          text=True, timeout=_cap(ctx, cap_s))
    assert done.returncode == 0, (
        f"docker {args[0]} exited {done.returncode}: {(done.stdout + done.stderr)[-800:]!r}")


def _push_runtime_image(ctx, runtime: str) -> str:
    """Build the runtime image on the OS-only base into an ECR repository the runtime may read."""
    require_tools("docker")
    ecr = ctx.client("ecr")
    scratch = Path(tempfile.mkdtemp(prefix="sim2real-blockdate-"))
    ctx.on_cleanup(lambda: shutil.rmtree(scratch, ignore_errors=True))
    env = ctx.subprocess_env()
    # A private client config keeps the registry login out of the host's docker config.
    (scratch / "docker").mkdir(mode=0o700)
    env["DOCKER_CONFIG"] = str(scratch / "docker")

    repo = ctx.unique_name("sim2real-blockdate-")
    made = ecr.create_repository(repositoryName=repo,
                                 tags=[{"Key": "sim2real", "Value": CHECK}])["repository"]
    ctx.on_cleanup(_teardown(lambda r=repo: ecr.delete_repository(repositoryName=r, force=True),
                             "RepositoryNotFoundException"))
    partition = made["repositoryArn"].split(":")[1]
    ecr.set_repository_policy(repositoryName=repo, policyText=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "LambdaPullsForThisRuntime", "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:DescribeImages"],
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:{partition}:lambda:{ctx.region}:"
                                             f"{ctx.account}:runtime/{runtime}"},
            },
        }],
    }))

    context_dir = scratch / "image"
    context_dir.mkdir()
    (context_dir / "bootstrap").write_text(_BOOTSTRAP)
    (context_dir / "bootstrap").chmod(0o755)
    (context_dir / "Dockerfile").write_text(
        f"FROM {_BASE_IMAGE}\nCOPY bootstrap /var/runtime/bootstrap\n")

    grant = ecr.get_authorization_token()["authorizationData"][0]
    password = base64.b64decode(grant["authorizationToken"]).decode().split(":", 1)[1]
    registry = urlsplit(ctx.endpoint_url(grant["proxyEndpoint"])).netloc
    _docker(ctx, env, ["login", "--username", "AWS", "--password-stdin", registry],
            cap_s=120, feed=password)
    ref = f"{registry}/{repo}:r1"
    ctx.on_cleanup(lambda: subprocess.run(["docker", "image", "rm", "-f", ref], env=env,
                                          capture_output=True, timeout=120, check=False))
    _docker(ctx, env, ["build", "--platform", "linux/amd64", "-t", ref, str(context_dir)],
            cap_s=600)
    _docker(ctx, env, ["push", ref], cap_s=600)
    return f"{made['repositoryUri']}:r1"


def _package(marker: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("marker.txt", marker)
    return buf.getvalue()


def _create_function(ctx, lam, name: str, role_arn: str, runtime_arn: str, marker: str):
    """CreateFunction on the runtime alias, retrying only while the new role propagates."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="custom", Role=role_arn, Handler="marker.handler",
                RuntimeConfig={"RuntimeArn": runtime_arn, "RuntimeAlias": _ALIAS},
                Architectures=["x86_64"], Code={"ZipFile": _package(marker)},
                Tags={"sim2real": CHECK})
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err.get("Message", "") or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _invoke(lam, name: str, nonce: str) -> dict:
    out = lam.invoke(FunctionName=name, Payload=json.dumps({"nonce": nonce}).encode())
    body = out["Payload"].read().decode()
    assert out["StatusCode"] == 200 and "FunctionError" not in out, (
        f"invoking {name} answered {out['StatusCode']!r} {out.get('FunctionError')!r}: {body!r}")
    return json.loads(body)


def _wait_ready(lam, name: str) -> None:
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _wait_updated(lam, name: str) -> None:
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:native", "plane:control", "plane:data")
def run(ctx) -> None:
    """A runtime's create block date refuses CreateFunction and its update block date refuses
    UpdateFunctionConfiguration and UpdateFunctionCode; functions already on it keep serving.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/cmr-lifecycle.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/cmr-using.html
    """
    lam = ctx.client("lambda")
    core = ctx.client("lambda-core")
    iam = ctx.client("iam")
    # The prior UTC day has been reached on the service side whatever the client clock skew.
    past = (datetime.now(timezone.utc) - timedelta(days=1)).date().isoformat()

    role = ctx.unique_name("sim2real-blockdate-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    runtime = ctx.unique_name("sim2real-blockdate-").lower()
    image = _push_runtime_image(ctx, runtime)
    runtime_arn = core.create_runtime(Name=runtime, Tags={"sim2real": CHECK})["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: core.delete_runtime(RuntimeName=runtime, RecoveryWindowInDays=7),
        "ResourceNotFoundException"))
    core.create_runtime_version(RuntimeName=runtime, Name="r1", ImageUri=image)
    ctx.on_cleanup(_teardown(
        lambda: core.delete_runtime_version(RuntimeName=runtime, Name="r1",
                                            RecoveryWindowInDays=7),
        "ResourceNotFoundException"))
    version = _until(ctx, lambda: core.get_runtime_version(RuntimeName=runtime, Name="r1"),
                     lambda v: v["State"] in ("ACTIVE", "FAILED"), cap_s=900,
                     what="runtime version r1 to settle")
    assert version["State"] == "ACTIVE", f"runtime version r1 settled as {version['State']!r}"
    core.create_runtime_alias(RuntimeName=runtime, Name=_ALIAS, RuntimeVersion="r1")
    ctx.on_cleanup(_teardown(
        lambda: core.delete_runtime_alias(RuntimeName=runtime, Name=_ALIAS,
                                          RecoveryWindowInDays=7),
        "ResourceNotFoundException"))
    alias = _until(ctx, lambda: core.get_runtime_alias(RuntimeName=runtime, Name=_ALIAS),
                   lambda a: a["State"] not in ("CREATING", "UPDATING"), cap_s=300,
                   what="runtime alias to settle")
    assert alias["State"] == "ACTIVE", f"runtime alias settled as {alias['State']!r}"

    serving = ctx.unique_name("sim2real-blockdate-on-")
    first_marker = secrets.token_hex(8)
    _create_function(ctx, lam, serving, role_arn, runtime_arn, first_marker)
    ctx.on_cleanup(_teardown(lambda f=serving: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    _wait_ready(lam, serving)
    nonce = secrets.token_hex(6)
    reply = _invoke(lam, serving, nonce)
    assert reply == {"marker": first_marker, "event": {"nonce": nonce}}, (
        f"the function on the runtime answered {reply!r} before any block date was set")

    def lifecycle_is(want: dict):
        return _until(
            ctx, lambda: core.get_runtime_alias(RuntimeName=runtime, Name=_ALIAS),
            lambda a: {k: v for k, v in (a.get("ReleaseLifecycle") or {}).items()
                       if k.endswith("Date")} == want,
            cap_s=120, what=f"the alias to report the lifecycle dates {want!r}")

    # Create blocked from a past date: a new function is refused, the serving one still updates.
    core.update_runtime(RuntimeName=runtime, ReleaseLifecycle={"FunctionCreateBlockDate": past})
    lifecycle_is({"FunctionCreateBlockDate": past})
    late = ctx.unique_name("sim2real-blockdate-new-")
    ctx.on_cleanup(_teardown(lambda f=late: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    got = _refusal(lambda: _create_function(ctx, lam, late, role_arn, runtime_arn, "late"))
    assert got == ("InvalidParameterValueException",
                   f"The runtime {runtime_arn} can no longer be used to create functions as of "
                   f"{past}. We recommend you use a supported runtime."), (
        f"CreateFunction past the create block date answered {got!r}")
    missing = _refusal(lambda: lam.get_function(FunctionName=late))
    assert missing[0] == "ResourceNotFoundException", (
        f"the refused function is readable anyway: GetFunction answered {missing!r}")
    lam.update_function_configuration(FunctionName=serving, Description="updated under create block")
    _wait_updated(lam, serving)
    nonce = secrets.token_hex(6)
    reply = _invoke(lam, serving, nonce)
    assert reply == {"marker": first_marker, "event": {"nonce": nonce}}, (
        f"the existing function answered {reply!r} after the create block date")

    # Update blocked from a past date: updates are refused, creating is open again.
    core.update_runtime(RuntimeName=runtime, ReleaseLifecycle={"FunctionUpdateBlockDate": past})
    lifecycle_is({"FunctionUpdateBlockDate": past})
    update_refusal = ("InvalidParameterValueException",
                      f"The runtime {runtime_arn} can no longer be used to update functions as "
                      f"of {past}. We recommend you use a supported runtime.")
    got = _refusal(lambda: lam.update_function_configuration(
        FunctionName=serving, Description="updated under update block"))
    assert got == update_refusal, (
        f"UpdateFunctionConfiguration past the update block date answered {got!r}")
    got = _refusal(lambda: lam.update_function_code(
        FunctionName=serving, ZipFile=_package(secrets.token_hex(8))))
    assert got == update_refusal, (
        f"UpdateFunctionCode past the update block date answered {got!r}")
    held = lam.get_function_configuration(FunctionName=serving)
    assert held.get("Description") == "updated under create block", (
        f"a refused update changed the description to {held.get('Description')!r}")
    nonce = secrets.token_hex(6)
    reply = _invoke(lam, serving, nonce)
    assert reply == {"marker": first_marker, "event": {"nonce": nonce}}, (
        f"the existing function answered {reply!r} after the update block date")
    late_marker = secrets.token_hex(8)
    _create_function(ctx, lam, late, role_arn, runtime_arn, late_marker)
    _wait_ready(lam, late)
    nonce = secrets.token_hex(6)
    reply = _invoke(lam, late, nonce)
    assert reply == {"marker": late_marker, "event": {"nonce": nonce}}, (
        f"the function created once the create block was lifted answered {reply!r}")

    # With the lifecycle cleared the refused update goes through.
    core.update_runtime(RuntimeName=runtime)
    lifecycle_is({})
    lam.update_function_configuration(FunctionName=serving, Description="updated after lifting")
    _wait_updated(lam, serving)
    after = lam.get_function_configuration(FunctionName=serving)
    assert after.get("Description") == "updated after lifting", (
        f"the update after clearing the lifecycle left Description {after.get('Description')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
