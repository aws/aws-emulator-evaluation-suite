"""delete-resource-policy-off-pattern-arn-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-resource-policy-off-pattern-arn-rejected"
GROUP = "resource_policy"
SERVICES = ["lambda"]

_RUNTIME = "python3.13"
_ROLE_PENDING = "The role defined for the function cannot be assumed by Lambda."
_SID = "owner-may-read-config"
# The pattern as the service states it in its refusal.
_ARN_PATTERN = (
    r"arn:(aws[a-zA-Z-]*)?:lambda:(eusc-)?[a-z]{2}((-gov)|(-iso([a-z]?)))?-[a-z]+-\d{1}:\d{12}:"
    r"(function:[a-zA-Z0-9-_]+(:(\$LATEST(\.PUBLISHED)?|[a-zA-Z0-9-_])+)?|runtime/[a-zA-Z0-9-_./]+)"
)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("entry.py", "def handler(event, context):\n    return None\n")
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
    name = ctx.unique_name("sim2real-rpdel-role-")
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteResourcePolicy refuses a ResourceArn that is a bare function name and leaves the
    policy and its revision in place; the function's complete ARN then removes it.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role_arn = _bare_role(ctx, iam)
    fn = ctx.unique_name("sim2real-rpdel-fn-")
    fn_arn = _create_once_role_assumable(
        lam, FunctionName=fn, Runtime=_RUNTIME, Handler="entry.handler", Role=role_arn,
        Code={"ZipFile": _package()}, Timeout=5, MemorySize=128, Tags={"sim2real": CHECK},
    )["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    document = {"Version": "2012-10-17", "Statement": [{
        "Sid": _SID, "Effect": "Allow",
        "Principal": {"AWS": f"arn:{fn_arn.split(':')[1]}:iam::{ctx.account}:root"},
        "Action": "lambda:GetFunctionConfiguration", "Resource": fn_arn}]}
    put = lam.put_resource_policy(ResourceArn=fn_arn, Policy=json.dumps(document))
    ctx.on_cleanup(_teardown(lambda: lam.delete_resource_policy(ResourceArn=fn_arn),
                             "ResourceNotFoundException"))
    revision = put["RevisionId"]

    got = _refusal(lambda: lam.delete_resource_policy(ResourceArn=fn))
    want = ("ValidationException",
            f"1 validation error detected: Value '{fn}' at 'resourceArn' failed to satisfy "
            f"constraint: Member must satisfy regular expression pattern: {_ARN_PATTERN}")
    assert got == want, f"ResourceArn given as a bare name answered {got!r}, expected {want!r}"

    kept = lam.get_resource_policy(ResourceArn=fn_arn)
    assert kept["RevisionId"] == revision, "the refused delete changed the policy's revision"
    kept_sids = [s.get("Sid") for s in json.loads(kept["Policy"])["Statement"]]
    assert kept_sids == [_SID], f"after the refused delete the policy holds {kept_sids!r}"

    deleted = lam.delete_resource_policy(ResourceArn=fn_arn)
    status = deleted["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"DeleteResourcePolicy with the complete ARN answered HTTP {status!r}"

    gone = _refusal(lambda: lam.get_resource_policy(ResourceArn=fn_arn))
    want_gone = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert gone == want_gone, f"GetResourcePolicy after the delete answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
