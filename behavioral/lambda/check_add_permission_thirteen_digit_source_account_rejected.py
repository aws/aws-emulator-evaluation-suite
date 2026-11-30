"""add-permission-thirteen-digit-source-account-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-thirteen-digit-source-account-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

# One digit longer than any account id; not an account anyone owns.
LONG_ACCOUNT = "1111222233334"


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", "def handler(event, context):\n    return 'ok'\n")
    return buf.getvalue()


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _quiet_if_gone(undo, *codes):
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return go


def _drop_log_group(logs, group: str) -> None:
    """Delete ``group`` until three successive reads miss it; raise when it keeps coming back."""
    deadline = time.monotonic() + 25
    misses = 0
    while misses < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in groups):
            misses = 0
            _quiet_if_gone(lambda: logs.delete_log_group(logGroupName=group),
                           "ResourceNotFoundException")()
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {group} still present after 25s")
            time.sleep(2)


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-srcacct-role-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _remove_function(lam, name: str) -> None:
    """Delete the function, then wait until it reads as absent before its role goes."""
    _quiet_if_gone(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")()
    for attempt in range(10):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name} still readable after its delete")


def _new_function(lam, **kw):
    """CreateFunction, retried only while the new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(**kw)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] == "InvalidParameterValueException"
                    and "cannot be assumed" in err.get("Message", "") and attempt < 9):
                time.sleep(min(2 ** attempt, 12))
                continue
            raise
    raise AssertionError("unreachable")


def _statements(lam, fn: str) -> dict:
    policy = json.loads(lam.get_policy(FunctionName=fn)["Policy"])
    return {s["Sid"]: s for s in policy["Statement"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddPermission refuses a SourceAccount of 13 digits and adds no statement, while the same
    grant scoped to a 12-digit account lands in the policy with an AWS:SourceAccount condition.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _execution_role(ctx)
    fn = ctx.unique_name("sim2real-srcacct-fn-")
    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/lambda/{fn}"))
    ctx.on_cleanup(lambda: _remove_function(lam, fn))
    _new_function(lam, FunctionName=fn, Runtime="python3.13", Role=role_arn,
                  Handler="main.handler", Code={"ZipFile": _package()},
                  Tags={"sim2real": CHECK})
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    bucket_arn = f"arn:aws:s3:::{fn}-uploads"
    grant = dict(FunctionName=fn, Action="lambda:InvokeFunction", Principal="s3.amazonaws.com",
                 SourceArn=bucket_arn)

    lam.add_permission(StatementId="scoped-to-owner", SourceAccount=ctx.account, **grant)
    stmts = _statements(lam, fn)
    assert set(stmts) == {"scoped-to-owner"}, f"policy statements are {sorted(stmts)!r}"
    cond = stmts["scoped-to-owner"].get("Condition", {})
    assert cond.get("StringEquals", {}).get("AWS:SourceAccount") == ctx.account, (
        f"the 12-digit SourceAccount must appear as an AWS:SourceAccount condition, got {cond!r}")

    got = _refused(lambda: lam.add_permission(
        StatementId="scoped-too-long", SourceAccount=LONG_ACCOUNT, **grant))
    want = ("ValidationException",
            f"2 validation errors detected: Value '{LONG_ACCOUNT}' at 'sourceAccount' failed to "
            "satisfy constraint: Member must have length less than or equal to 12; Value "
            f"'{LONG_ACCOUNT}' at 'sourceAccount' failed to satisfy constraint: Member must "
            "satisfy regular expression pattern: \\d{12}")
    assert got == want, f"13-digit SourceAccount: expected {want!r}, got {got!r}"

    after = _statements(lam, fn)
    assert set(after) == {"scoped-to-owner"}, (
        f"the refused grant must add no statement; policy now holds {sorted(after)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
