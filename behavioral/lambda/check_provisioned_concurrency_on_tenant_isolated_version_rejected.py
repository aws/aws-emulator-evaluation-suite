"""provisioned-concurrency-on-tenant-isolated-version-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "provisioned-concurrency-on-tenant-isolated-version-rejected"
GROUP = "tenant-isolation"
SERVICES = ["lambda"]

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

_CODE = (
    "import os\n"
    "def handler(event, context):\n"
    "    return {'tenant': context.tenant_id,\n"
    "            'version': os.environ['AWS_LAMBDA_FUNCTION_VERSION']}\n"
)


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _CODE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_groups(logs, names: list[str], *, reads: int = 6, interval_s: float = 5.0,
                     budget_s: float = 45.0) -> None:
    """Delete ``names`` until ``reads`` consecutive rounds find all absent; raise if any keeps returning."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        present = [n for n in names
                   if any(g["logGroupName"] == n for g in
                          logs.describe_log_groups(logGroupNamePrefix=n)["logGroups"])]
        if present:
            absent = 0
            for name in present:
                try:
                    logs.delete_log_group(logGroupName=name)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log groups {present} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _create(lam, name: str, role_arn: str, **extra) -> None:
    """CreateFunction, retrying only while the new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _bundle()}, Tags={"sim2real": CHECK}, **extra,
            )
            return
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assume" not in msg:
                raise
            # IAM propagation: a just-created role is briefly not assumable by Lambda.
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the execution role never became assumable by Lambda")


def _delete_function(lam, name: str) -> None:
    """Delete the function and wait until it reads as gone, so no environment outlives it."""
    lam.delete_function(FunctionName=name)
    for _ in range(15):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(1)
    raise AssertionError(f"function {name} still readable 15s after DeleteFunction")


def _remove_role(iam, role: str) -> None:
    try:
        iam.detach_role_policy(RoleName=role, PolicyArn=_BASIC)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn()`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _until_ready(lam, name: str, field: str, want: str, budget_s: float, cap_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        value = lam.get_function_configuration(FunctionName=name).get(field)
        if value == want:
            return
        if value == "Failed" or time.monotonic() > deadline:
            if value != "Failed" and budget_s < cap_s:
                raise TimeoutError(
                    f"{field} of {name} stopped at {value!r}: "
                    "the run budget ended first; not graded"
                )
            raise AssertionError(f"{field} of {name} stopped at {value!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """Provisioned concurrency on a published version of a PER_TENANT function is refused and
    no configuration is stored, while the same request on a version of a function without
    tenant isolation is accepted and that PER_TENANT version still serves a tenant's invoke.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/tenant-isolation.html
    """
    lam, iam, logs = ctx.client("lambda"), ctx.client("iam"), ctx.client("logs")
    fn, twin = ctx.unique_name("sim2real-behav-tpc-"), ctx.unique_name("sim2real-behav-tpc-twin-")
    # Reaped last: once both functions are gone and the role removed, nothing can recreate a group.
    ctx.on_cleanup(lambda: _reap_log_groups(logs, [f"/aws/lambda/{fn}", f"/aws/lambda/{twin}"]))

    role = ctx.unique_name("sim2real-behav-tpc-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC)

    _create(lam, fn, role_arn, TenancyConfig={"TenantIsolationMode": "PER_TENANT"})
    ctx.on_cleanup(_teardown(lambda: _delete_function(lam, fn), "ResourceNotFoundException"))
    _create(lam, twin, role_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_function(lam, twin), "ResourceNotFoundException"))
    for name in (fn, twin):
        _until_ready(lam, name, "State", "Active", _budget_s(ctx, 120.0, 90), 120.0)

    version = lam.publish_version(FunctionName=fn)["Version"]
    twin_version = lam.publish_version(FunctionName=twin)["Version"]
    for name in (fn, twin):
        _until_ready(lam, name, "LastUpdateStatus", "Successful", _budget_s(ctx, 120.0, 90), 120.0)

    accepted = lam.put_provisioned_concurrency_config(
        FunctionName=twin, Qualifier=twin_version, ProvisionedConcurrentExecutions=1
    )
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_provisioned_concurrency_config(FunctionName=twin, Qualifier=twin_version),
        "ResourceNotFoundException", "ProvisionedConcurrencyConfigNotFoundException",
    ))
    assert accepted.get("RequestedProvisionedConcurrentExecutions") == 1 and accepted.get(
        "Status"
    ) in ("IN_PROGRESS", "READY"), (
        "the version without tenant isolation answered requested "
        f"{accepted.get('RequestedProvisionedConcurrentExecutions')!r}, status {accepted.get('Status')!r}"
    )
    stored = lam.get_provisioned_concurrency_config(FunctionName=twin, Qualifier=twin_version)
    assert stored.get("RequestedProvisionedConcurrentExecutions") == 1, (
        "GetProvisionedConcurrencyConfig on the control version reports requested "
        f"{stored.get('RequestedProvisionedConcurrentExecutions')!r}, expected 1"
    )

    try:
        leaked = lam.put_provisioned_concurrency_config(
            FunctionName=fn, Qualifier=version, ProvisionedConcurrentExecutions=1
        )
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        ctx.on_cleanup(_teardown(
            lambda: lam.delete_provisioned_concurrency_config(FunctionName=fn, Qualifier=version),
            "ResourceNotFoundException", "ProvisionedConcurrencyConfigNotFoundException",
        ))
        raise AssertionError(f"provisioned concurrency was accepted: {leaked.get('Status')!r}")
    assert (code, message) == (
        "InvalidParameterValueException",
        "Provisioned concurrency is not supported for functions enabled with tenancy configuration.",
    ), f"PutProvisionedConcurrencyConfig on the PER_TENANT version answered {code!r}: {message!r}"

    absent = _refused(
        lambda: lam.get_provisioned_concurrency_config(FunctionName=fn, Qualifier=version)
    )
    assert absent == (
        "ProvisionedConcurrencyConfigNotFoundException",
        "No Provisioned Concurrency Config found for this function",
    ), f"after the refusal, GetProvisionedConcurrencyConfig answered {absent!r}"

    tenant = f"{fn}-east"
    resp = lam.invoke(FunctionName=fn, Qualifier=version, TenantId=tenant, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp and body == {"tenant": tenant, "version": version}, (
        f"the PER_TENANT version answered {resp.get('FunctionError')!r} with {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
