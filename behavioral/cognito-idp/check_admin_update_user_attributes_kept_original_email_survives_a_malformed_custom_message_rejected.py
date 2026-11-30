"""admin-update-user-attributes-kept-original-email-survives-a-malformed-custom-message-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-update-user-attributes-kept-original-email-survives-a-malformed-custom-message-rejected"
GROUP = "triggers"
SERVICES = ["cognito-idp"]

_FIRST = "ooto@simulator.amazonses.com"
_SECOND = "success@simulator.amazonses.com"
_NAME = "Rowan Ashby"

# Replies with the event it received, unless the caller's metadata asks for a reply that is not an event.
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
    role = ctx.unique_name("sim2real-keepmail-role-")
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

    name = ctx.unique_name("sim2real-keepmail-fn-")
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


def _held(idp, pool_id, user) -> tuple:
    """The (email, email_verified) pair AdminGetUser reports for ``user``."""
    attrs = {a["Name"]: a["Value"]
             for a in idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserAttributes"]}
    return attrs.get("email"), attrs.get("email_verified")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """With email kept until verified, AdminUpdateUserAttributes is refused with InvalidLambdaResponseException
    when the custom message reply is not the event, keeping the verified original; a well-formed reply is
    accepted, storing a name sent with it while the verified original email still stays."""
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn_arn = _function(ctx, lam, iam, logs)

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-keepmail-pool-"),
        UserPoolTags={"sim2real": CHECK},
        AutoVerifiedAttributes=["email"],
        UserAttributeUpdateSettings={"AttributesRequireVerificationBeforeUpdate": ["email"]},
        LambdaConfig={"CustomMessage": fn_arn},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="pool-custom-message", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )

    user = ctx.unique_name("sim2real-keepmail-user-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _FIRST}, {"Name": "email_verified", "Value": "true"}],
    )
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
                             "UserNotFoundException", "ResourceNotFoundException"))
    assert _held(idp, pool_id, user) == (_FIRST, "true"), (
        f"the new user holds {_held(idp, pool_id, user)!r}, expected {(_FIRST, 'true')!r}"
    )

    def change(reply):
        return idp.admin_update_user_attributes(
            UserPoolId=pool_id, Username=user,
            UserAttributes=[{"Name": "email", "Value": _SECOND}],
            ClientMetadata={"reply": reply},
        )

    got = _refusal(lambda: change("malformed"))
    assert got == ("InvalidLambdaResponseException", "Unrecognizable lambda output"), (
        f"a custom message reply that is not the event answered {got!r}"
    )
    held = _held(idp, pool_id, user)
    assert held == (_FIRST, "true"), (
        f"after the refused change the user holds {held!r}, expected the verified original"
    )

    # The legal neighbour: the same change with a well-formed reply is accepted. The name sent
    # beside it is stored at once, and the verified original email still answers until confirmed.
    idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=user,
        UserAttributes=[{"Name": "email", "Value": _SECOND}, {"Name": "name", "Value": _NAME}],
        ClientMetadata={"reply": "event"},
    )
    attrs = {a["Name"]: a["Value"]
             for a in idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserAttributes"]}
    held = (attrs.get("email"), attrs.get("email_verified"), attrs.get("name"))
    assert held == (_FIRST, "true", _NAME), (
        f"after the accepted change the user holds {held!r}, expected the verified original "
        f"email and the new name {_NAME!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
