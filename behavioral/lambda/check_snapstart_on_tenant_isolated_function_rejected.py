"""snapstart-on-tenant-isolated-function-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapstart-on-tenant-isolated-function-rejected"
GROUP = "tenant-isolation"
SERVICES = ["lambda"]

_SOURCE = """\
def handler(event, context):
    return {"ok": True}
"""

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _package() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _SOURCE)
    return raw.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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


def _error_code(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` draws; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _window(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _exec_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-tss-")[:64]
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _new_function(ctx, lam, role: str, **extra) -> str:
    """An Active function, retrying only while the new role is not yet assumable."""
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-tss-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Role=role, Runtime="python3.13", Handler="main.handler",
                Code={"ZipFile": _package()}, Timeout=5, MemorySize=128,
                Tags={"sim2real": CHECK}, **extra,
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    else:
        raise AssertionError("the execution role never became assumable by Lambda")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + _window(ctx, 180.0)
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return name
        assert state == "Pending", f"function reached state {state!r}, expected Active"
        if time.monotonic() > deadline:
            raise AssertionError(f"function still {state!r} when its wait ran out")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunction refuses SnapStart together with PER_TENANT tenant isolation and creates no
    function, while the same SnapStart setting is accepted without tenant isolation.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/tenant-isolation.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _exec_role(ctx)
    snap = {"ApplyOn": "PublishedVersions"}
    plain = _new_function(ctx, lam, role, SnapStart=snap)
    plain_cfg = lam.get_function_configuration(FunctionName=plain)
    plain_snap = plain_cfg["SnapStart"]
    assert plain_snap["ApplyOn"] == "PublishedVersions", (
        f"control function reports SnapStart {plain_snap!r}"
    )

    refused = ctx.unique_name("sim2real-tss-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{refused}"))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=refused),
                             "ResourceNotFoundException"))
    got = _error_code(lambda: lam.create_function(
        FunctionName=refused, Role=role, Runtime="python3.13", Handler="main.handler",
        Code={"ZipFile": _package()}, Timeout=5, MemorySize=128, Tags={"sim2real": CHECK},
        TenancyConfig={"TenantIsolationMode": "PER_TENANT"}, SnapStart=snap))
    assert got == (
        "InvalidParameterValueException",
        "SnapStart is not supported for functions enabled with tenancy configuration.",
    ), (
        f"SnapStart with tenant isolation drew {got!r}"
    )

    # The refused function's ARN shares the control's prefix; only the name differs.
    refused_arn = plain_cfg["FunctionArn"].rsplit(":", 1)[0] + ":" + refused
    absent = _error_code(lambda: lam.get_function(FunctionName=refused))
    assert absent == ("ResourceNotFoundException", f"Function not found: {refused_arn}"), (
        f"reading the refused function gave {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
