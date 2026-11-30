"""add-permission-action-over-length-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-action-over-length-rejected"
GROUP = "permissions"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_ACTION_MAX = 10000


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _make_function(ctx, lam, iam) -> str:
    role = ctx.unique_name("sim2real-apact-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-apact-fn-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    # A freshly created role is not assumable by Lambda at once; CreateFunction says so.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )
    return fn


def _statement_ids(lam, fn) -> list[str]:
    try:
        policy = lam.get_policy(FunctionName=fn)["Policy"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return sorted(s["Sid"] for s in json.loads(policy)["Statement"])


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddPermission refuses an Action past its 10000-character bound as a request over 5120 bytes
    and stores no statement, while a real action on the same function is stored and readable.
    """
    lam = ctx.client("lambda")
    fn = _make_function(ctx, lam, ctx.client("iam"))

    too_long = "lambda:" + "I" * (_ACTION_MAX + 1 - len("lambda:"))
    assert len(too_long) == _ACTION_MAX + 1, f"built an action of {len(too_long)} characters"
    code, message = _refusal(lambda: lam.add_permission(
        FunctionName=fn, StatementId="too-long-action", Action=too_long, Principal=ctx.account,
    ))
    # The whole AddPermission request is capped well below the member's own length bound.
    expected = "Request must be smaller than 5120 bytes for the AddPermission operation"
    assert (code, message) == ("RequestEntityTooLargeException", expected), (
        f"a {_ACTION_MAX + 1}-character Action gave {code!r}: {message[:200]!r}"
    )
    assert _statement_ids(lam, fn) == [], (
        f"the refused statement left a policy behind: {_statement_ids(lam, fn)!r}"
    )

    lam.add_permission(
        FunctionName=fn, StatementId="own-account-invoke", Action="lambda:InvokeFunction",
        Principal=ctx.account,
    )
    policy = json.loads(lam.get_policy(FunctionName=fn)["Policy"])
    stored = {s["Sid"]: s for s in policy["Statement"]}
    assert sorted(stored) == ["own-account-invoke"], (
        f"policy statements after the accepted add were {sorted(stored)!r}"
    )
    assert stored["own-account-invoke"]["Action"] == "lambda:InvokeFunction", (
        f"stored action was {stored['own-account-invoke']['Action']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
