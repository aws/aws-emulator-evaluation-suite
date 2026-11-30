"""create-function-rejects-two-architectures."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-function-rejects-two-architectures'
GROUP = 'architecture'
SERVICES = ['lambda']

_SOURCE = (
    "import platform\n"
    "def main(event, context):\n"
    "    return {'machine': platform.machine()}\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_ASSUME_PENDING = "The role defined for the function cannot be assumed by Lambda."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _drop_function(lam, name: str) -> None:
    """Delete the function and wait until a read reports it gone, so its role outlives it."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for attempt in range(10):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"function {name} still readable after its delete")


def _create_when_role_ready(lam, **request):
    """CreateFunction, retried only while the new execution role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err["Message"] != _ASSUME_PENDING:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunction takes exactly one architecture: a list naming two is refused and creates
    nothing, while a single arm64 entry deploys a function that executes on aarch64.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-arch-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    single = ctx.unique_name("sim2real-arch-one-")
    double = ctx.unique_name("sim2real-arch-two-")
    common = {
        "Runtime": "python3.13", "Handler": "app.main", "Role": role_arn,
        "Code": {"ZipFile": _archive()}, "MemorySize": 128, "Timeout": 10,
        "Tags": {"sim2real": CHECK},
    }

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{single}"))
    created = _create_when_role_ready(lam, FunctionName=single, Architectures=["arm64"], **common)
    ctx.on_cleanup(lambda: _drop_function(lam, single))
    assert created["Architectures"] == ["arm64"], (
        f"a one-entry list came back as {created['Architectures']!r}, expected ['arm64']"
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=single, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    ctx.on_cleanup(lambda: _drop_function(lam, double))
    code, message = _error(lambda: lam.create_function(
        FunctionName=double, Architectures=["x86_64", "arm64"], **common
    ))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value '[x86_64, arm64]' at 'architectures' failed to "
        "satisfy constraint: Member must have length less than or equal to 1",
    ), f"two architectures were refused with {code!r}: {message!r}"

    gone = _error(lambda: lam.get_function(FunctionName=double))
    assert gone == (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{double}",
    ), f"the refused create left something readable: {gone!r}"

    config = lam.get_function_configuration(FunctionName=single)
    assert config["Architectures"] == ["arm64"], (
        f"the deployed function reports architectures {config['Architectures']!r}"
    )
    out = lam.invoke(FunctionName=single, Payload=b"{}")
    assert "FunctionError" not in out, f"the arm64 function errored: {out['Payload'].read()!r}"
    body = json.loads(out["Payload"].read())
    assert body == {"machine": "aarch64"}, f"the arm64 function ran on {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
