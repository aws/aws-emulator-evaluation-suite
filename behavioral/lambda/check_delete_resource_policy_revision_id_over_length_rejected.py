"""delete-resource-policy-revision-id-over-length-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-resource-policy-revision-id-over-length-rejected"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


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
    role = ctx.unique_name("sim2real-drprev-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-drprev-fn-")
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


def _policy_doc(account: str, fn_arn: str) -> str:
    partition = fn_arn.split(":")[1]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnAccountInvoke", "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
            "Action": "lambda:InvokeFunction", "Resource": fn_arn,
        }],
    })


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteResourcePolicy refuses a RevisionId one character past its 36-character length and the
    policy survives at its revision; the exact 36-character revision then deletes it.
    """
    lam = ctx.client("lambda")
    fn = _make_function(ctx, lam, ctx.client("iam"))
    fn_arn = lam.get_function_configuration(FunctionName=fn)["FunctionArn"]

    put = lam.put_resource_policy(ResourceArn=fn_arn, Policy=_policy_doc(ctx.account, fn_arn))
    ctx.on_cleanup(_teardown(lambda: lam.delete_resource_policy(ResourceArn=fn_arn),
                             "ResourceNotFoundException"))
    revision = put["RevisionId"]
    assert len(revision) == 36, f"PutResourcePolicy returned a {len(revision)}-character revision"

    too_long = revision + "0"
    code, message = _refusal(
        lambda: lam.delete_resource_policy(ResourceArn=fn_arn, RevisionId=too_long)
    )
    # One character past the length also breaks the UUID pattern; both constraints are reported.
    expected = (
        f"2 validation errors detected: Value '{too_long}' at 'revisionId' failed to satisfy "
        "constraint: Member must have length less than or equal to 36; "
        f"Value '{too_long}' at 'revisionId' failed to satisfy constraint: Member must satisfy "
        "regular expression pattern: [0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a 37-character RevisionId gave {code!r}: {message!r}"
    )

    kept = lam.get_resource_policy(ResourceArn=fn_arn)
    assert kept["RevisionId"] == revision, "the refused delete changed the policy's revision"
    assert json.loads(kept["Policy"])["Statement"][0]["Sid"] == "OwnAccountInvoke", (
        f"policy after the refused delete: {kept['Policy']!r}"
    )

    lam.delete_resource_policy(ResourceArn=fn_arn, RevisionId=revision)
    gone = _refusal(lambda: lam.get_resource_policy(ResourceArn=fn_arn))
    assert gone == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"reading the policy after the 36-character revision deleted it gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
