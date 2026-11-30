"""add-permission-action-outside-lambda-namespace-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-action-outside-lambda-namespace-rejected"
GROUP = "resource-policy"
SERVICES = ["lambda"]

ACTION_PATTERN = "(lambda:[*]|lambda:[a-zA-Z]+|[*])"

TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
ROLE_PENDING = "The role defined for the function cannot be assumed by Lambda."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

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


def _refused(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; an acceptance raises instead."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _create_function(lam, **params):
    """CreateFunction, retried with backoff while the fresh execution role propagates."""
    for attempt in range(10):
        try:
            return lam.create_function(**params)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err["Message"] != ROLE_PENDING:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _statements(lam, fn: str) -> dict:
    policy = json.loads(lam.get_policy(FunctionName=fn)["Policy"])
    return {s["Sid"]: s for s in policy["Statement"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """AddPermission refuses an Action outside the lambda: namespace or with a non-letter in its
    name, and adds no statement, while lambda:GetFunction and lambda:* are stored as given.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-addperm-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.py", "def handler(event, context):\n    return 'ok'\n")
    fn = ctx.unique_name("sim2real-addperm-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="main.handler",
        Code={"ZipFile": buf.getvalue()}, MemorySize=128, Timeout=5, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    owner = f"arn:aws:iam::{ctx.account}:root"

    lam.add_permission(FunctionName=fn, StatementId="read-config", Action="lambda:GetFunction",
                       Principal=ctx.account)

    bad = {"dash-in-name": "lambda:Get-Function", "other-namespace": "s3:GetObject"}
    for sid, action in bad.items():
        got = _refused(lambda s=sid, a=action: lam.add_permission(
            FunctionName=fn, StatementId=s, Action=a, Principal=ctx.account))
        assert got == (
            "ValidationException",
            f"1 validation error detected: Value '{action}' at 'action' failed to satisfy "
            f"constraint: Member must satisfy regular expression pattern: {ACTION_PATTERN}",
        ), f"AddPermission with Action {action!r} was refused with {got!r}"

    lam.add_permission(FunctionName=fn, StatementId="any-action", Action="lambda:*",
                       Principal=ctx.account)

    stored = _statements(lam, fn)
    assert sorted(stored) == ["any-action", "read-config"], (
        f"the function policy holds statements {sorted(stored)!r}; refused ones must be absent"
    )
    for sid, action in (("read-config", "lambda:GetFunction"), ("any-action", "lambda:*")):
        st = stored[sid]
        assert (st["Effect"], st["Action"], st["Resource"], st["Principal"]) == (
            "Allow", action, fn_arn, {"AWS": owner},
        ), f"statement {sid!r} was stored as {st!r}"

    lam.remove_permission(FunctionName=fn, StatementId="any-action")
    never = "dash-in-name"
    after = _refused(lambda: lam.remove_permission(FunctionName=fn, StatementId=never))
    assert after == (
        "ResourceNotFoundException",
        f"Statement {never} is not found in resource policy.",
    ), f"removing a statement whose AddPermission was refused gave {after!r}"
    remaining = sorted(_statements(lam, fn))
    assert remaining == ["read-config"], f"after removing any-action the policy holds {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
