"""tenant-isolated-function-url-config-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tenant-isolated-function-url-config-rejected"
GROUP = "tenant-isolation"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'served': True}\n"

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
    name = ctx.unique_name("sim2real-tiurl-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _function(ctx, lam, role_arn: str, *, isolated: bool) -> str:
    """Create an Active python function, per-tenant isolated or not, retrying while the role propagates."""
    name = ctx.unique_name("sim2real-tiurl-")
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
    """A function URL cannot be attached to a per-tenant isolated function, while the same request
    on an otherwise identical shared function succeeds; the isolated function is left with no URL.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/tenant-isolation.html
    """
    lam = ctx.client("lambda")
    role_arn = _execution_role(ctx)
    shared = _function(ctx, lam, role_arn, isolated=False)
    isolated = _function(ctx, lam, role_arn, isolated=True)

    mode = lam.get_function_configuration(FunctionName=isolated).get("TenancyConfig")
    assert mode == {"TenantIsolationMode": "PER_TENANT"}, (
        f"the isolated function reports TenancyConfig {mode!r}"
    )

    created = lam.create_function_url_config(FunctionName=shared, AuthType="AWS_IAM")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=shared),
                             "ResourceNotFoundException"))
    read_back = lam.get_function_url_config(FunctionName=shared)
    assert read_back["FunctionUrl"] == created["FunctionUrl"], (
        f"the shared function's URL reads back as {read_back['FunctionUrl']!r}, "
        f"not the created {created['FunctionUrl']!r}"
    )
    assert read_back["AuthType"] == "AWS_IAM", f"AuthType read back as {read_back['AuthType']!r}"

    def attach_to_isolated():
        made = lam.create_function_url_config(FunctionName=isolated, AuthType="AWS_IAM")
        ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=isolated),
                                 "ResourceNotFoundException"))
        return made

    code, message = _refusal(attach_to_isolated)
    assert code == "InvalidParameterValueException", (
        f"a URL on a per-tenant function was refused with {code!r}: {message!r}"
    )
    assert message == (
        "Function URL is not supported for functions enabled with tenancy configuration."
    ), f"unexpected refusal message: {message!r}"

    missing, _ = _refusal(lambda: lam.get_function_url_config(FunctionName=isolated))
    assert missing == "ResourceNotFoundException", (
        f"reading the refused URL gave {missing!r} rather than ResourceNotFoundException"
    )
    listed = lam.list_function_url_configs(FunctionName=isolated)["FunctionUrlConfigs"]
    assert listed == [], f"the isolated function lists URL configs after the refusal: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
