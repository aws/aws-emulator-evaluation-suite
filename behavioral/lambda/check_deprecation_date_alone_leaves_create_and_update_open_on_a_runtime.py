"""deprecation-date-alone-leaves-create-and-update-open-on-a-runtime."""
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

CHECK = "deprecation-date-alone-leaves-create-and-update-open-on-a-runtime"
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


def _docker(ctx, env, args, *, cap_s: float, feed: str | None = None) -> None:
    done = subprocess.run(["docker", *args], env=env, input=feed, capture_output=True,
                          text=True, timeout=_cap(ctx, cap_s))
    assert done.returncode == 0, (
        f"docker {args[0]} exited {done.returncode}: {(done.stdout + done.stderr)[-800:]!r}")


def _push_runtime_image(ctx, runtime: str) -> str:
    """Build the runtime image on the OS-only base into an ECR repository the runtime may read."""
    require_tools("docker")
    ecr = ctx.client("ecr")
    scratch = Path(tempfile.mkdtemp(prefix="sim2real-deprecated-"))
    ctx.on_cleanup(lambda: shutil.rmtree(scratch, ignore_errors=True))
    env = ctx.subprocess_env()
    # A private client config keeps the registry login out of the host's docker config.
    (scratch / "docker").mkdir(mode=0o700)
    env["DOCKER_CONFIG"] = str(scratch / "docker")

    repo = ctx.unique_name("sim2real-deprecated-")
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


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:native",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A runtime whose DeprecationDate has arrived reads as DEPRECATED, yet CreateFunction,
    UpdateFunctionCode and UpdateFunctionConfiguration on it still succeed and the code serves.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/cmr-lifecycle.html
    """
    lam = ctx.client("lambda")
    core = ctx.client("lambda-core")
    iam = ctx.client("iam")
    # The prior UTC day has arrived on the service side whatever the client clock skew.
    past = (datetime.now(timezone.utc) - timedelta(days=1)).date().isoformat()

    role = ctx.unique_name("sim2real-deprecated-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    runtime = ctx.unique_name("sim2real-deprecated-").lower()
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

    older = ctx.unique_name("sim2real-deprecated-old-")
    old_marker = secrets.token_hex(8)
    _create_function(ctx, lam, older, role_arn, runtime_arn, old_marker)
    ctx.on_cleanup(_teardown(lambda f=older: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    _wait_ready(lam, older)

    # The date alone, with no state named, is read back as DEPRECATED.
    core.update_runtime(RuntimeName=runtime, ReleaseLifecycle={"DeprecationDate": past})
    life = _until(ctx, lambda: core.get_runtime_alias(RuntimeName=runtime, Name=_ALIAS),
                  lambda a: (a.get("ReleaseLifecycle") or {}).get("DeprecationDate") == past,
                  cap_s=120, what="the alias to report the deprecation date")["ReleaseLifecycle"]
    assert life == {"ReleaseState": "DEPRECATED", "DeprecationDate": past}, (
        f"the alias reports lifecycle {life!r}, expected DEPRECATED as of {past}")
    on_runtime = core.get_runtime(RuntimeName=runtime).get("ReleaseLifecycle")
    assert on_runtime == {"ReleaseState": "DEPRECATED", "DeprecationDate": past}, (
        f"GetRuntime reports lifecycle {on_runtime!r}, expected DEPRECATED as of {past}")

    newer = ctx.unique_name("sim2real-deprecated-new-")
    ctx.on_cleanup(_teardown(lambda f=newer: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    new_marker = secrets.token_hex(8)
    _create_function(ctx, lam, newer, role_arn, runtime_arn, new_marker)
    _wait_ready(lam, newer)
    nonce = secrets.token_hex(6)
    reply = _invoke(lam, newer, nonce)
    assert reply == {"marker": new_marker, "event": {"nonce": nonce}}, (
        f"a function created on the deprecated runtime answered {reply!r}")

    swapped = secrets.token_hex(8)
    lam.update_function_code(FunctionName=older, ZipFile=_package(swapped))
    _wait_updated(lam, older)
    lam.update_function_configuration(FunctionName=older, Description="updated while deprecated")
    _wait_updated(lam, older)
    conf = lam.get_function_configuration(FunctionName=older)
    assert (conf.get("Description"), conf.get("Runtime")) == ("updated while deprecated", "custom"), (
        f"after the updates the function reads {conf.get('Description')!r} on {conf.get('Runtime')!r}")
    nonce = secrets.token_hex(6)
    reply = _invoke(lam, older, nonce)
    assert reply == {"marker": swapped, "event": {"nonce": nonce}}, (
        f"after UpdateFunctionCode on the deprecated runtime the function answered {reply!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
