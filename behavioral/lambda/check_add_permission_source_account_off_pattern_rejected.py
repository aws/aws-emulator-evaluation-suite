"""add-permission-source-account-off-pattern-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-source-account-off-pattern-rejected"
GROUP = "permissions"
SERVICES = ["lambda"]

_RUNTIME = "python3.13"
_ROLE_PENDING = "The role defined for the function cannot be assumed by Lambda."
_NOT_TWELVE_DIGITS = "abcdefghijkl"
_SID = "s3-in-own-account"


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fn.py", "def handler(event, context):\n    return 'ok'\n")
    return buf.getvalue()


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _teardown(undo, *gone_codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _bare_role(ctx, iam):
    """An execution role Lambda may assume, with no permissions of its own."""
    name = ctx.unique_name("sim2real-srcacct-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_once_role_assumable(lam, **params):
    """CreateFunction, retried with backoff only while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return lam.create_function(**params)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err.get("Message") != _ROLE_PENDING:
                raise
            if attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """AddPermission refuses a SourceAccount that is not twelve digits and stores no statement,
    while the owning account's id is stored as the statement's AWS:SourceAccount condition.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role_arn = _bare_role(ctx, iam)
    fn = ctx.unique_name("sim2real-srcacct-fn-")
    _create_once_role_assumable(
        lam, FunctionName=fn, Runtime=_RUNTIME, Handler="fn.handler", Role=role_arn,
        Code={"ZipFile": _package()}, Timeout=5, MemorySize=128, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    def grant(source_account):
        return lam.add_permission(
            FunctionName=fn, StatementId=_SID, Action="lambda:InvokeFunction",
            Principal="s3.amazonaws.com", SourceAccount=source_account,
        )

    no_policy = ("ResourceNotFoundException", "The resource you requested does not exist.")

    got = _refusal(lambda: grant(_NOT_TWELVE_DIGITS))
    want = ("ValidationException",
            f"1 validation error detected: Value '{_NOT_TWELVE_DIGITS}' at 'sourceAccount' failed "
            "to satisfy constraint: Member must satisfy regular expression pattern: \\d{12}")
    assert got == want, f"SourceAccount {_NOT_TWELVE_DIGITS!r} answered {got!r}, expected {want!r}"

    after_refusal = _refusal(lambda: lam.get_policy(FunctionName=fn))
    assert after_refusal == no_policy, (
        f"GetPolicy after the refused grant answered {after_refusal!r}, expected {no_policy!r}")

    added = json.loads(grant(ctx.account)["Statement"])
    assert added["Sid"] == _SID, f"AddPermission echoed statement id {added.get('Sid')!r}"

    stored = json.loads(lam.get_policy(FunctionName=fn)["Policy"])
    statements = stored["Statement"]
    assert [s["Sid"] for s in statements] == [_SID], (
        f"the stored policy holds statements {[s.get('Sid') for s in statements]!r}")
    only = statements[0]
    assert only["Principal"] == {"Service": "s3.amazonaws.com"}, (
        f"the stored principal is {only['Principal']!r}")
    assert only["Action"] == "lambda:InvokeFunction", f"the stored action is {only['Action']!r}"
    condition = only.get("Condition")
    want_condition = {"StringEquals": {"AWS:SourceAccount": ctx.account}}
    assert condition == want_condition, (
        f"the stored condition has operators {sorted(condition or {})!r} and keys "
        f"{sorted(k for v in (condition or {}).values() for k in v)!r}, expected "
        "StringEquals on AWS:SourceAccount naming the owning account")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
