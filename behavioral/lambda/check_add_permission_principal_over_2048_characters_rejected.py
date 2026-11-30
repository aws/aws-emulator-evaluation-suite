"""add-permission-principal-over-2048-characters-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-principal-over-2048-characters-rejected"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_HANDLER = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'ok'}\n"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    return buf.getvalue()


def _make_function(ctx, lam, iam, name: str) -> None:
    """A python function behind a fresh execution role; role deleted after the function."""
    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    code = _package()
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role, Handler="app.handler",
                Code={"ZipFile": code}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})


def _statement_ids(lam, name: str) -> set[str]:
    policy = json.loads(lam.get_policy(FunctionName=name)["Policy"])
    return {s["Sid"] for s in policy["Statement"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddPermission refuses a Principal longer than 2048 characters at validation, while one of
    exactly 2048 passes it; neither lands in the policy beside a service-principal grant.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-permlen-")
    _make_function(ctx, lam, iam, name)

    lam.add_permission(
        FunctionName=name, StatementId="control", Action="lambda:InvokeFunction",
        Principal="s3.amazonaws.com", SourceAccount=ctx.account,
    )
    ctx.on_cleanup(_teardown(
        lambda: lam.remove_permission(FunctionName=name, StatementId="control"),
        "ResourceNotFoundException"))

    too_long = "a" * 2049
    got = _refusal(lambda: lam.add_permission(
        FunctionName=name, StatementId="overlong", Action="lambda:InvokeFunction",
        Principal=too_long))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'principal' failed to satisfy "
        "constraint: Member must have length less than or equal to 2048",
    ), (
        f"a 2049-character Principal was answered {got[0]!r} with a {len(got[1])}-character "
        f"message starting {got[1][:120]!r}"
    )

    at_limit = "a" * 2048
    near = _refusal(lambda: lam.add_permission(
        FunctionName=name, StatementId="atlimit", Action="lambda:InvokeFunction",
        Principal=at_limit))
    # Past the length check, the principal is judged by form and this one names no principal.
    assert near == (
        "InvalidParameterValueException",
        "The provided principal was invalid. Please check the principal and try again.",
    ), (
        f"a 2048-character Principal was answered {near[0]!r}: {near[1][:200]!r}"
    )

    sids = _statement_ids(lam, name)
    assert sids == {"control"}, f"the function policy holds statements {sorted(sids)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
