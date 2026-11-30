"""admin-update-user-attributes-malformed-custom-message-reply-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-update-user-attributes-malformed-custom-message-reply-rejected"
GROUP = "trigger-response-validation"
SERVICES = ["cognito-idp"]

_MAILBOX = "success@simulator.amazonses.com"
_NEXT_MAILBOX = "ooto@simulator.amazonses.com"

# The message function answers with a JSON list instead of the event only when the caller's
# ClientMetadata asks for it, so one pool and one trigger serve both the control and the refusal.
_HANDLER = """
def handler(event, context):
    meta = (event.get("request") or {}).get("clientMetadata") or {}
    if meta.get("reply") == "list":
        return ["not", "an", "event"]
    return event
"""


def _refusal(fn):
    """The (code, message) of the ClientError fn raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _teardown(undo, *not_found):
    """A cleanup running undo(); only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
    """Delete log group name until several consecutive reads find it absent."""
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


def _message_function(ctx):
    """A role Lambda can assume (no permissions) and the message function; returns its ARN."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = ctx.unique_name("sim2real-cmsg-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    name = ctx.unique_name("sim2real-cmsg-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    # A new role is not assumable by Lambda at once; retry only that refusal, a bounded number of times.
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _email(idp, pool_id, username):
    """The user's (email, email_verified) as AdminGetUser reads them."""
    attrs = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
    values = {a["Name"]: a["Value"] for a in attrs}
    return values.get("email"), values.get("email_verified")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A CustomMessage reply that is not the event fails an email change with
    InvalidLambdaResponseException, yet the new unverified email is already stored; with a
    well-formed reply a further email change for the same user succeeds and is stored.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/troubleshooting.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-custom-message.html
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    fn_arn = _message_function(ctx)

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cmsg-pool-"),
        AutoVerifiedAttributes=["email"],
        LambdaConfig={"CustomMessage": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="cognito-custom-message", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )

    control = ctx.unique_name("sim2real-ctl-")
    subject = ctx.unique_name("sim2real-sub-")
    for username in (control, subject):
        idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")

    # Positive control: the same change answered with the event itself is accepted and stored.
    idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=control, UserAttributes=[{"Name": "email", "Value": _MAILBOX}],
    )
    got = _email(idp, pool_id, control)
    assert got == (_MAILBOX, "false"), f"control user's (email, email_verified) after the change: {got!r}"

    refused = _refusal(lambda: idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=subject, UserAttributes=[{"Name": "email", "Value": _MAILBOX}],
        ClientMetadata={"reply": "list"},
    ))
    assert refused == ("InvalidLambdaResponseException", "Unrecognizable lambda output"), (
        f"a CustomMessage reply that is a JSON list gave {refused!r}"
    )
    # The attribute write commits before the message trigger runs, so the refusal does not undo it.
    after = _email(idp, pool_id, subject)
    assert after == (_MAILBOX, "false"), f"after the refused change (email, email_verified) is {after!r}"

    # Restore: with a well-formed reply, a real change of the same user's email succeeds and is stored.
    idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=subject, UserAttributes=[{"Name": "email", "Value": _NEXT_MAILBOX}],
    )
    restored = _email(idp, pool_id, subject)
    assert restored == (_NEXT_MAILBOX, "false"), (
        f"after a well-formed reply (email, email_verified) is {restored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
