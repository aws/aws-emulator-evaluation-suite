"""custom-message-trigger-stall-rejects-admin-email-change-but-keeps-new-email."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-message-trigger-stall-rejects-admin-email-change-but-keeps-new-email"
GROUP = "triggers"
SERVICES = ["cognito-idp"]

# The handler holds the reply past Cognito's fixed 5 s trigger window only when the caller asks.
_HANDLER = """
import time

def handler(event, context):
    meta = (event.get("request") or {}).get("clientMetadata") or {}
    if meta.get("hold") == "on":
        time.sleep(9)
    return event
"""

_FIRST = "success@simulator.amazonses.com"
_SECOND = "ooto@simulator.amazonses.com"
_THIRD = "complaint@simulator.amazonses.com"
_FOURTH = "bounce@simulator.amazonses.com"
_LAMBDA_CODES = ("UnexpectedLambdaException", "UserLambdaValidationException",
                 "InvalidLambdaResponseException", "AccessDeniedException")


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _teardown(undo, *gone):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise
    return run_undo


def _reap_log_group(logs, name, budget_s=60.0):
    """Delete the function's log group until three reads in a row find none."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=name),
                      "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _contact(cog, pool_id, username):
    """(email, email_verified) as AdminGetUser reports them."""
    attrs = cog.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
    named = {a["Name"]: a["Value"] for a in attrs}
    return named.get("email"), named.get("email_verified")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A CustomMessage trigger that outlasts the fixed 5 s window makes AdminUpdateUserAttributes fail
    with UnexpectedLambdaException, yet the new email is already stored, unverified, as AdminGetUser
    shows; a later change with a prompt trigger succeeds and replaces it.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-working-with-lambda-triggers.html
    """
    cog = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-cmsg-hold-")
    ctx.on_cleanup(lambda n=fn_name: _reap_log_group(logs, f"/aws/lambda/{n}"))

    role_name = ctx.unique_name("sim2real-cmsg-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))

    fn_arn = None
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _zip(_HANDLER)}, Timeout=30,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(2 + attempt)
    ctx.on_cleanup(_teardown(lambda n=fn_name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 120))
    while lam.get_function_configuration(FunctionName=fn_name)["State"] != "Active":
        assert time.monotonic() < deadline, "the trigger function never became Active"
        time.sleep(2)

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cmsg-pool-"),
        AutoVerifiedAttributes=["email"],
        LambdaConfig={"CustomMessage": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: cog.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_name, StatementId="cognito-custom-message",
        Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
        SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )

    username = ctx.unique_name("sim2real-member-")
    cog.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _FIRST},
                        {"Name": "email_verified", "Value": "true"}],
    )

    # Positive control: a prompt trigger lets the change through, once the invoke grant applies.
    for attempt in range(10):
        try:
            cog.admin_update_user_attributes(
                UserPoolId=pool_id, Username=username,
                UserAttributes=[{"Name": "email", "Value": _SECOND}],
                ClientMetadata={"hold": "off"},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _LAMBDA_CODES or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    accepted = _contact(cog, pool_id, username)
    assert accepted == (_SECOND, "false"), (
        f"the accepted change left (email, email_verified) {accepted!r}, expected "
        f"{(_SECOND, 'false')!r}"
    )

    got = _refusal(lambda: cog.admin_update_user_attributes(
        UserPoolId=pool_id, Username=username,
        UserAttributes=[{"Name": "email", "Value": _THIRD}],
        ClientMetadata={"hold": "on"},
    ))
    assert got == ("UnexpectedLambdaException",
                   "CustomMessage invocation failed due to error Socket timeout while invoking "
                   "Lambda function."), f"a stalled CustomMessage trigger answered {got!r}"

    # The attribute write precedes the verification message the trigger was building.
    after = _contact(cog, pool_id, username)
    assert after == (_THIRD, "false"), (
        f"after the refused change (email, email_verified) was {after!r}, expected "
        f"{(_THIRD, 'false')!r}"
    )

    # Recovery: once the trigger answers promptly again, a further change goes through.
    cog.admin_update_user_attributes(
        UserPoolId=pool_id, Username=username,
        UserAttributes=[{"Name": "email", "Value": _FOURTH}],
        ClientMetadata={"hold": "off"},
    )
    final = _contact(cog, pool_id, username)
    assert final == (_FOURTH, "false"), (
        f"the change after the refusal left (email, email_verified) {final!r}, expected "
        f"{(_FOURTH, 'false')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
