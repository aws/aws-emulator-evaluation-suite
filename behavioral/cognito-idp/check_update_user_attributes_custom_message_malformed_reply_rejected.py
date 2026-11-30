"""update-user-attributes-custom-message-malformed-reply-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-user-attributes-custom-message-malformed-reply-rejected"
GROUP = "triggers"
SERVICES = ["cognito-idp"]

_PASSWORD = "Wq4$ndR8zT1e"
_FIRST = "ooto@simulator.amazonses.com"
_SECOND = "success@simulator.amazonses.com"

# Replies with the event it got, unless the caller's metadata asks for a reply that is not an event.
_HANDLER = """
def handler(event, context):
    meta = (event.get("request") or {}).get("clientMetadata") or {}
    if meta.get("reply") == "malformed":
        return "this is not a trigger event"
    return event
"""


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _delete_function(lam, name: str) -> None:
    """Delete the function and wait until it is gone, so its role outlives it."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(20):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(1)
    raise AssertionError("the trigger function was still readable 20 s after its delete")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _function(ctx, lam, iam, logs) -> str:
    """A trigger function with an execution role of its own; returns the function ARN."""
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

    name = ctx.unique_name("sim2real-cmsg-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    code = _zip()
    delay = 1.0
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": code}, Timeout=5, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until it propagates.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    ctx.on_cleanup(lambda: _delete_function(lam, name))
    # Bounded by what is left of the check's budget, with a floor so a short budget still waits.
    wait_s = max(20.0, min(240.0, (ctx.time_left() or 240.0) - 60.0))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": int(wait_s // 2)}
    )
    return arn


def _attrs(idp, token) -> dict:
    return {a["Name"]: a["Value"] for a in idp.get_user(AccessToken=token)["UserAttributes"]}


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UpdateUserAttributes changing an email is refused with InvalidLambdaResponseException when the
    custom message trigger replies with something that is not the event, yet the new email is stored
    unverified; a well-formed reply, and the same call once the trigger is removed, both succeed."""
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn_arn = _function(ctx, lam, iam, logs)

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cmsg-pool-"),
        UserPoolTags={"sim2real": CHECK},
        AutoVerifiedAttributes=["email"],
        LambdaConfig={"CustomMessage": fn_arn},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="cognito-custom-message", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-cmsg-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    user = ctx.unique_name("sim2real-cmsg-user-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _FIRST}, {"Name": "email_verified", "Value": "true"}],
    )
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
                             "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_PASSWORD, Permanent=True)
    token = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]["AccessToken"]

    # Positive control: the same trigger replying with the event lets the change through.
    ok = idp.update_user_attributes(
        AccessToken=token, UserAttributes=[{"Name": "email", "Value": _SECOND}],
        ClientMetadata={"reply": "event"},
    )
    sent = [d["AttributeName"] for d in ok["CodeDeliveryDetailsList"]]
    assert sent == ["email"], f"a well-formed reply delivered codes for {sent!r}, expected ['email']"
    email = _attrs(idp, token).get("email")
    assert email == _SECOND, f"after the accepted update the email is {email!r}"

    def broken():
        return idp.update_user_attributes(
            AccessToken=token, UserAttributes=[{"Name": "email", "Value": _FIRST}],
            ClientMetadata={"reply": "malformed"},
        )

    got = _refusal(broken)
    assert got == ("InvalidLambdaResponseException", "Unrecognizable lambda output"), (
        f"a custom message reply that is not the event answered {got!r}"
    )
    # The attribute is written before the verification message is composed, so the refused call
    # has already replaced the email, and left it unverified since no code went out.
    after = _attrs(idp, token)
    assert (after.get("email"), after.get("email_verified")) == (_FIRST, "false"), (
        f"after the refused update email and email_verified are "
        f"{(after.get('email'), after.get('email_verified'))!r}, expected {(_FIRST, 'false')!r}"
    )

    idp.update_user_pool(UserPoolId=pool_id, AutoVerifiedAttributes=["email"], LambdaConfig={})
    configured = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("LambdaConfig", {})
    assert "CustomMessage" not in configured, f"the trigger is still configured: {configured!r}"
    # Put the email back so the identical update is a change again, then repeat it.
    idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=user, UserAttributes=[{"Name": "email", "Value": _SECOND}]
    )
    restored = broken()
    sent = [d["AttributeName"] for d in restored["CodeDeliveryDetailsList"]]
    assert sent == ["email"], f"with no trigger the update delivered codes for {sent!r}"
    email = _attrs(idp, token).get("email")
    assert email == _FIRST, f"with no trigger the identical update left the email at {email!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
