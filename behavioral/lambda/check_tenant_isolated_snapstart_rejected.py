"""tenant-isolated-snapstart-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tenant-isolated-snapstart-rejected"
GROUP = "tenant-isolation"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'restored': False}\n"

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _code_zip() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", _SOURCE)
    return raw.getvalue()


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-tisnap-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _function(ctx, lam, role_arn: str, *, isolated: bool) -> str:
    """Create an Active python function, per-tenant isolated or not, retrying while the role propagates."""
    name = ctx.unique_name("sim2real-tisnap-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    extra = {"TenancyConfig": {"TenantIsolationMode": "PER_TENANT"}} if isolated else {}
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Role=role_arn, Runtime="python3.13", Handler="app.handler",
                Code={"ZipFile": _code_zip()}, Timeout=5, MemorySize=128,
                Tags={"sim2real": CHECK}, **extra,
            )
            break
        except ClientError as exc:
            # A new execution role is not assumable by Lambda until IAM propagates it.
            if "cannot be assumed" not in exc.response["Error"].get("Message", "") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name


def _refusal(fn) -> tuple:
    """``(code, message)`` the call is refused with; a call that succeeds fails the check."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {outcome!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Turning on SnapStart for a per-tenant isolated function is refused and leaves ApplyOn None,
    while the identical update on a shared function is applied.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/tenant-isolation.html
    """
    lam = ctx.client("lambda")
    role_arn = _execution_role(ctx)
    shared = _function(ctx, lam, role_arn, isolated=False)
    isolated = _function(ctx, lam, role_arn, isolated=True)
    snap = {"ApplyOn": "PublishedVersions"}

    lam.update_function_configuration(FunctionName=shared, SnapStart=snap)
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=shared, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    applied = lam.get_function_configuration(FunctionName=shared)["SnapStart"]["ApplyOn"]
    assert applied == "PublishedVersions", f"the shared function reads ApplyOn {applied!r}"

    code, message = _refusal(
        lambda: lam.update_function_configuration(FunctionName=isolated, SnapStart=snap)
    )
    assert code == "InvalidParameterValueException", (
        f"SnapStart on a per-tenant function was refused with {code!r}: {message!r}"
    )
    assert message == (
        "SnapStart is not supported for functions enabled with tenancy configuration."
    ), f"unexpected refusal message: {message!r}"

    after = lam.get_function_configuration(FunctionName=isolated)
    assert after["SnapStart"]["ApplyOn"] == "None", (
        f"the refused update left SnapStart {after['SnapStart']!r} on the isolated function"
    )
    assert after["TenancyConfig"] == {"TenantIsolationMode": "PER_TENANT"}, (
        f"the isolated function reports TenancyConfig {after.get('TenancyConfig')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
