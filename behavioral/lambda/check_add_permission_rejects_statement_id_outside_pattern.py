"""add-permission-rejects-statement-id-outside-pattern."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'add-permission-rejects-statement-id-outside-pattern'
GROUP = 'permissions'
SERVICES = ['lambda']

_SOURCE = (
    "def main(event, context):\n"
    "    return {'ok': True}\n"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """AddPermission accepts a statement id of letters, digits, hyphens and underscores only:
    one with a period is refused and leaves the function without a policy.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-sid-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-sid-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    created = _create_when_role_ready(
        lam, FunctionName=fn, Runtime="python3.13", Handler="app.main", Role=role_arn,
        Code={"ZipFile": _archive()}, MemorySize=128, Timeout=10, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _drop_function(lam, fn))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    grant = {
        "FunctionName": fn, "Action": "lambda:InvokeFunction",
        "Principal": "s3.amazonaws.com", "SourceAccount": ctx.account,
    }

    bad_sid = "allow.bucket"
    code, message = _error(lambda: lam.add_permission(StatementId=bad_sid, **grant))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{bad_sid}' at 'statementId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: ([a-zA-Z0-9-_]+)",
    ), f"statement id {bad_sid!r} was refused with {code!r}: {message!r}"

    empty = _error(lambda: lam.get_policy(FunctionName=fn))
    assert empty == (
        "ResourceNotFoundException",
        "The resource you requested does not exist.",
    ), f"after the refused grant the function policy read gave {empty!r}"

    good_sid = "Allow-bucket_2"
    added = json.loads(lam.add_permission(StatementId=good_sid, **grant)["Statement"])
    assert added["Sid"] == good_sid, f"the accepted statement came back with Sid {added['Sid']!r}"

    policy = json.loads(lam.get_policy(FunctionName=fn)["Policy"])
    sids = [s["Sid"] for s in policy["Statement"]]
    assert sids == [good_sid], f"the function policy holds statement ids {sids!r}"
    stmt = policy["Statement"][0]
    assert stmt["Resource"] == created["FunctionArn"], (
        f"the statement names a resource of shape {stmt['Resource'].split(':')[:6]!r}"
    )
    assert stmt["Condition"] == {"StringEquals": {"AWS:SourceAccount": ctx.account}}, (
        f"the statement condition keys are {sorted(stmt.get('Condition', {}))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
