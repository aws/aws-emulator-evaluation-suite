"""remove-permission-statement-id-outside-pattern-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "remove-permission-statement-id-outside-pattern-rejected"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_HANDLER_TEXT = """\
def entry(event, context):
    return "ok"
"""

_ROLE_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


def _zipped() -> bytes:
    sink = io.BytesIO()
    with zipfile.ZipFile(sink, "w", zipfile.ZIP_DEFLATED) as pkg:
        pkg.writestr("perm.py", _HANDLER_TEXT)
    return sink.getvalue()


def _safe_undo(action, *not_found: str):
    """Cleanup wrapper: swallow only the listed not-found codes, raise on every other failure."""

    def perform() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return perform


def _sweep_log_group(logs, group: str, budget_s: float = 60.0) -> None:
    """Delete ``group`` until three straight reads miss it; raise if it persists past the budget."""
    cutoff = time.monotonic() + budget_s
    streak = 0
    while streak < 3:
        present = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in present):
            streak = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            streak += 1
        if streak < 3:
            if time.monotonic() > cutoff:
                raise AssertionError(f"{group!r} was recreated for all of {budget_s}s")
            time.sleep(2.0)


def _expect_error(call) -> tuple:
    """``(code, message)`` from the refused call; a success raises with the response it got."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted although a refusal was expected: {reply!r}")


def _new_function(ctx, lam) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-rmp-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ROLE_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_safe_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-rmp-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _sweep_log_group(logs, f"/aws/lambda/{fn}"))
    # Lambda refuses a role it cannot assume yet; that clears once IAM has propagated the role.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Role=role_arn, Runtime="python3.13", Handler="perm.entry",
                Code={"ZipFile": _zipped()}, Timeout=5, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if attempt == 9 or "cannot be assumed" not in exc.response["Error"].get("Message", ""):
                raise
            time.sleep(min(1.0 + attempt * 2.0, 10.0))
    ctx.on_cleanup(
        _safe_undo(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return fn


def _sids(lam, fn: str) -> set:
    policy = json.loads(lam.get_policy(FunctionName=fn)["Policy"])
    return {stmt["Sid"] for stmt in policy["Statement"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RemovePermission's StatementId must match [a-zA-Z0-9-_.]+: an id with '!' is refused and
    removes nothing, an id with '.' passes the pattern and is not found, and the granted id removes.
    """
    lam = ctx.client("lambda")
    fn = _new_function(ctx, lam)

    sid = "allow-s3_ingest-v1"
    lam.add_permission(
        FunctionName=fn, StatementId=sid, Action="lambda:InvokeFunction",
        Principal="s3.amazonaws.com", SourceAccount=ctx.account,
    )
    ctx.on_cleanup(
        _safe_undo(lambda: lam.remove_permission(FunctionName=fn, StatementId=sid),
                   "ResourceNotFoundException")
    )
    assert _sids(lam, fn) == {sid}, f"the function policy holds {_sids(lam, fn)!r}"

    bad = "allow-s3!ingest"
    refused = _expect_error(lambda: lam.remove_permission(FunctionName=fn, StatementId=bad))
    assert refused == (
        "ValidationException",
        f"1 validation error detected: Value '{bad}' at 'statementId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: ([a-zA-Z0-9-_.]+)",
    ), f"a StatementId containing '!' was refused with {refused!r}"
    assert _sids(lam, fn) == {sid}, (
        f"after the refused removal the policy holds {_sids(lam, fn)!r}, expected {sid!r} kept"
    )

    dotted = "allow-s3.ingest"
    unknown = _expect_error(lambda: lam.remove_permission(FunctionName=fn, StatementId=dotted))
    assert unknown == (
        "ResourceNotFoundException", f"Statement {dotted} is not found in resource policy."
    ), (
        f"a well-formed StatementId with no statement answered {unknown!r}"
    )
    assert _sids(lam, fn) == {sid}, f"the policy holds {_sids(lam, fn)!r} after the dotted removal"

    lam.remove_permission(FunctionName=fn, StatementId=sid)
    after = _expect_error(lambda: lam.get_policy(FunctionName=fn))
    assert after == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"reading the policy after its only statement was removed answered {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
