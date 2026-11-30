"""tenant-isolated-provisioned-concurrency-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tenant-isolated-provisioned-concurrency-rejected"
GROUP = "tenant-isolation"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'warm': True}\n"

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
    name = ctx.unique_name("sim2real-tipc-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _published(ctx, lam, role_arn: str, *, isolated: bool) -> tuple:
    """``(name, version)`` of a new python function, per-tenant isolated or not, with version 1."""
    name = ctx.unique_name("sim2real-tipc-")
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
    version = lam.publish_version(FunctionName=name)["Version"]
    assert version == "1", f"the first published version of {name} is {version!r}, not '1'"
    return name, version


def _refusal(fn) -> tuple:
    """``(code, message)`` the call is refused with; a call that succeeds fails the check."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {outcome!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Provisioned concurrency on a version of a per-tenant isolated function is refused, while the
    same request on a shared function's version is stored; the isolated version keeps no config.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/tenant-isolation.html
    """
    lam = ctx.client("lambda")
    role_arn = _execution_role(ctx)
    shared, shared_version = _published(ctx, lam, role_arn, isolated=False)
    isolated, isolated_version = _published(ctx, lam, role_arn, isolated=True)

    lam.put_provisioned_concurrency_config(
        FunctionName=shared, Qualifier=shared_version, ProvisionedConcurrentExecutions=1
    )
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_provisioned_concurrency_config(
            FunctionName=shared, Qualifier=shared_version),
        "ResourceNotFoundException", "ProvisionedConcurrencyConfigNotFoundException",
    ))
    stored = lam.get_provisioned_concurrency_config(FunctionName=shared, Qualifier=shared_version)
    assert stored["RequestedProvisionedConcurrentExecutions"] == 1, (
        f"the shared version reads back {stored['RequestedProvisionedConcurrentExecutions']!r} "
        "requested executions, not 1"
    )

    def provision_isolated():
        made = lam.put_provisioned_concurrency_config(
            FunctionName=isolated, Qualifier=isolated_version, ProvisionedConcurrentExecutions=1
        )
        ctx.on_cleanup(_teardown(
            lambda: lam.delete_provisioned_concurrency_config(
                FunctionName=isolated, Qualifier=isolated_version),
            "ResourceNotFoundException", "ProvisionedConcurrencyConfigNotFoundException",
        ))
        return made

    code, message = _refusal(provision_isolated)
    assert code == "InvalidParameterValueException", (
        f"provisioned concurrency on a per-tenant function was refused with {code!r}: {message!r}"
    )
    assert message == (
        "Provisioned concurrency is not supported for functions enabled with tenancy configuration."
    ), f"unexpected refusal message: {message!r}"

    missing, _ = _refusal(lambda: lam.get_provisioned_concurrency_config(
        FunctionName=isolated, Qualifier=isolated_version))
    assert missing == "ProvisionedConcurrencyConfigNotFoundException", (
        f"reading the refused config gave {missing!r}"
    )
    pages = lam.get_paginator("list_provisioned_concurrency_configs").paginate(FunctionName=isolated)
    configs = [c for page in pages for c in page["ProvisionedConcurrencyConfigs"]]
    assert configs == [], f"the isolated function lists provisioned configs: {configs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
