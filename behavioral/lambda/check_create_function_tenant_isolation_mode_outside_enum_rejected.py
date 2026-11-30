"""create-function-tenant-isolation-mode-outside-enum-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-tenant-isolation-mode-outside-enum-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_ROLE_NOT_READY = "The role defined for the function cannot be assumed by Lambda."


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _create_once_role_assumable(lam, **kwargs) -> dict:
    """CreateFunction, waiting out a freshly created role that Lambda cannot assume yet."""
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err.get("Message") != _ROLE_NOT_READY:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _function_names(lam) -> set[str]:
    names: set[str] = set()
    for page in lam.get_paginator("list_functions").paginate():
        names.update(f["FunctionName"] for f in page["Functions"])
    return names


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunction refuses a TenancyConfig TenantIsolationMode outside its enum and creates
    nothing, while the same request with PER_TENANT creates a function that reports that mode.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-tenancy-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    common = {
        "Runtime": "python3.13",
        "Role": role_arn,
        "Handler": "app.handler",
        "Code": {"ZipFile": _package()},
        "Tags": {"sim2real": CHECK},
    }

    isolated = ctx.unique_name("sim2real-tenancy-ok-")
    made = _create_once_role_assumable(
        lam, FunctionName=isolated, TenancyConfig={"TenantIsolationMode": "PER_TENANT"}, **common
    )
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=isolated), "ResourceNotFoundException")
    )
    assert made.get("TenancyConfig") == {"TenantIsolationMode": "PER_TENANT"}, (
        f"CreateFunction with PER_TENANT answered TenancyConfig {made.get('TenancyConfig')!r}"
    )

    refused = ctx.unique_name("sim2real-tenancy-bad-")
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=refused), "ResourceNotFoundException")
    )
    got = _refusal(
        lambda: lam.create_function(
            FunctionName=refused, TenancyConfig={"TenantIsolationMode": "SHARED"}, **common
        )
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value 'SHARED' at 'tenancyConfig.tenantIsolationMode' "
        "failed to satisfy constraint: Member must satisfy enum value set: [PER_TENANT]",
    )
    assert got == expected, f"an out-of-enum TenantIsolationMode was answered {got!r}, expected {expected!r}"

    names: set[str] = set()
    for attempt in range(10):
        names = _function_names(lam)
        if isolated in names:
            break
        time.sleep(min(2 ** attempt, 8))
    assert isolated in names, "ListFunctions never listed the function created with PER_TENANT"
    assert refused not in names, "ListFunctions lists the function whose TenantIsolationMode was refused"

    cfg = lam.get_function_configuration(FunctionName=isolated)
    assert cfg.get("TenancyConfig") == {"TenantIsolationMode": "PER_TENANT"}, (
        f"GetFunctionConfiguration reported TenancyConfig {cfg.get('TenancyConfig')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
