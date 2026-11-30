"""admin-update-user-attributes-declined-by-custom-message-trigger-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-update-user-attributes-declined-by-custom-message-trigger-rejected"
GROUP = "trigger-validation"
SERVICES = ["cognito-idp"]

_DECLINE = "address change declined by policy"
_HANDLER = f'''
def handler(event, context):
    if event.get("triggerSource") == "CustomMessage_UpdateUserAttribute":
        if (event["request"].get("clientMetadata") or {{}}).get("review") == "strict":
            raise ValueError("{_DECLINE}")
    return event
'''
_OLD_EMAIL = "ooto@simulator.amazonses.com"
_NEW_EMAIL = "success@simulator.amazonses.com"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(fn):
    """(code, message) of the ClientError fn raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {out!r}")


def _gone(fn, *codes):
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise
    return undo


def _purge_log_group(logs, name, budget_s=120.0):
    """Delete the function's log group until three reads in a row find it absent."""
    end = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > end:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s} s")
            time.sleep(2)


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _function(ctx, lam, name, role_arn):
    """Create the trigger function, retrying while the new role is not yet assumable."""
    pause = 2.0
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Handler="index.handler",
                Role=role_arn,
                Code={"ZipFile": _bundle()},
                Timeout=5,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": max(10, int(_time_left(ctx) / 8))}
    )
    return arn


def _attrs(idp, pool_id, username):
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    return {a["Name"]: a["Value"] for a in user["UserAttributes"]}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A CustomMessage trigger that raises makes an email change fail with UserLambdaValidationException
    naming the function's error, while the address is still stored unverified; a change that needs
    no message, and the same email change with metadata the trigger accepts, both succeed.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-custom-message.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    idp = ctx.client("cognito-idp")

    role = ctx.unique_name("sim2real-cmsg-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-cmsg-fn-")
    ctx.on_cleanup(lambda: _purge_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _function(ctx, lam, fn, role_arn)

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cmsg-pool-"),
        AutoVerifiedAttributes=["email"],
        LambdaConfig={"CustomMessage": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn,
        StatementId="user-pool-invoke",
        Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com",
        SourceArn=pool["Arn"],
        SourceAccount=ctx.account,
    )

    username = ctx.unique_name("staff-")
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "email", "Value": _OLD_EMAIL},
            {"Name": "email_verified", "Value": "true"},
            {"Name": "given_name", "Value": "Ana"},
        ],
    )
    strict = {"review": "strict"}

    # A change that needs no verification message never reaches the trigger and is applied.
    idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=username, ClientMetadata=strict,
        UserAttributes=[{"Name": "given_name", "Value": "Bea"}],
    )
    renamed = _attrs(idp, pool_id, username)
    assert (renamed.get("given_name"), renamed.get("email")) == ("Bea", _OLD_EMAIL), (
        f"after the given_name update the user holds {renamed!r}"
    )

    refused = _refusal(lambda: idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=username, ClientMetadata=strict,
        UserAttributes=[{"Name": "email", "Value": _NEW_EMAIL}],
    ))
    expected = ("UserLambdaValidationException", f"CustomMessage failed with error {_DECLINE}.")
    assert refused == expected, f"the declined email change answered {refused!r}, expected {expected!r}"

    # The refusal reports the failed message, not a rolled-back update: the address is stored unverified.
    after = _attrs(idp, pool_id, username)
    seen = (after.get("email"), after.get("email_verified"), after.get("given_name"))
    assert seen == (_NEW_EMAIL, "false", "Bea"), (
        f"after the declined change the user holds (email, email_verified, given_name)={seen!r}, "
        f"expected {(_NEW_EMAIL, 'false', 'Bea')!r}"
    )

    # The same email change with metadata the trigger accepts passes through it and is applied.
    idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=username, ClientMetadata={"review": "lenient"},
        UserAttributes=[{"Name": "email", "Value": _OLD_EMAIL}],
    )
    restored = _attrs(idp, pool_id, username)
    seen = (restored.get("email"), restored.get("given_name"))
    assert seen == (_OLD_EMAIL, "Bea"), (
        f"after the accepted email change the user holds (email, given_name)={seen!r}, "
        f"expected {(_OLD_EMAIL, 'Bea')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
