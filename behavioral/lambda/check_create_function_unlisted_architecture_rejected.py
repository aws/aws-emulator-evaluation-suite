"""create-function-unlisted-architecture-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-unlisted-architecture-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

RUNTIME = "python3.13"
BAD_ARCH = "x86-64"

SOURCE = """\
import platform


def handler(event, context):
    return {"machine": platform.machine()}
"""


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", SOURCE)
    return buf.getvalue()


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _ignore_missing(undo, *codes):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _reap_logs(logs, group: str) -> None:
    """Delete ``group`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + 25
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            _ignore_missing(lambda: logs.delete_log_group(logGroupName=group),
                            "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {group} kept reappearing for 25s")
            time.sleep(2)


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-arch-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_fn(lam, name: str) -> None:
    """Delete the function and wait until a read no longer finds it, so its role outlives it."""
    _ignore_missing(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")()
    for attempt in range(10):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name} still readable after its delete")


def _create(lam, **kw):
    """CreateFunction, retrying only while IAM has not yet made the fresh role assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(**kw)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] == "InvalidParameterValueException"
                    and "cannot be assumed" in err.get("Message", "") and attempt < 9):
                time.sleep(min(2 ** attempt, 12))
                continue
            raise
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunction refuses an architecture outside x86_64/arm64 and creates nothing, while the
    same request naming arm64 creates a function that then runs on an aarch64 machine.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _make_role(ctx)
    fn = ctx.unique_name("sim2real-arch-fn-")
    request = dict(FunctionName=fn, Runtime=RUNTIME, Role=role_arn, Handler="app.handler",
                   Code={"ZipFile": _zip_bytes()}, Timeout=10, MemorySize=128,
                   Tags={"sim2real": CHECK})

    ctx.on_cleanup(lambda: _reap_logs(logs, f"/aws/lambda/{fn}"))
    ctx.on_cleanup(lambda: _delete_fn(lam, fn))
    got = _refusal(lambda: _create(lam, Architectures=[BAD_ARCH], **request))
    want = ("ValidationException",
            f"1 validation error detected: Value '[{BAD_ARCH}]' at 'architectures' failed to "
            "satisfy constraint: Member must satisfy constraint: [Member must satisfy enum "
            "value set: [x86_64, arm64], Member must not be null]")
    assert got == want, f"unlisted architecture: expected {want!r}, got {got!r}"

    missing = _refusal(lambda: lam.get_function(FunctionName=fn))
    want_missing = ("ResourceNotFoundException",
                    f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}")
    assert missing == want_missing, (
        f"the refused create must leave no function: expected {want_missing!r}, got {missing!r}")

    created = _create(lam, Architectures=["arm64"], **request)
    assert created["Architectures"] == ["arm64"], (
        f"CreateFunction answered architectures {created['Architectures']!r}, expected ['arm64']")
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    conf = lam.get_function_configuration(FunctionName=fn)
    assert conf["Architectures"] == ["arm64"], (
        f"GetFunctionConfiguration reports {conf['Architectures']!r}, expected ['arm64']")

    out = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = json.loads(out["Payload"].read())
    assert out["StatusCode"] == 200 and "FunctionError" not in out, (
        f"invoke of the arm64 function failed: status {out['StatusCode']!r}, body {body!r}")
    assert body == {"machine": "aarch64"}, (
        f"the arm64 function must run on aarch64, handler reported {body!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
