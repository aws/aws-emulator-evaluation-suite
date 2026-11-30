"""custom-message-trigger-error-rejects-forgot-password-without-issuing-a-code."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-message-trigger-error-rejects-forgot-password-without-issuing-a-code"
GROUP = "lambda-triggers"
SERVICES = ["cognito-idp"]

_MAILBOX = "success@simulator.amazonses.com"
_SECRET = "Kv8#pRw2!mQz5Tn"
_WRONG_CODE = "000000"
_REFUSAL_TEXT = "reset requests are closed for this account"
_HANDLER = f'''
def handler(event, context):
    meta = event["request"].get("clientMetadata") or {{}}
    if event["triggerSource"] == "CustomMessage_ForgotPassword" and meta.get("gate") == "closed":
        raise RuntimeError("{_REFUSAL_TEXT}")
    return event
'''
_REFUSED = ("UserLambdaValidationException", f"CustomMessage failed with error {_REFUSAL_TEXT}.")
_NO_CODE = ("ExpiredCodeException", "Invalid code provided, please request a code again.")
_WRONG = ("CodeMismatchException", "Invalid verification code provided, please try again.")
_TAGS = {"sim2real": "custom-message-forgot-password"}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float) -> None:
    """Delete ``name`` until three consecutive reads find it absent; raise when the budget ends."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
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
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s:.0f}s")
            time.sleep(2)


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn()`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded with keys {sorted(result)!r}")


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-cmsg-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    policy = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

    def drop() -> None:
        _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                  "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(drop)
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    return arn


def _function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the trigger function, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=3, Tags=_TAGS,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _user(c, pool_id: str, username: str) -> None:
    c.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _MAILBOX},
                        {"Name": "email_verified", "Value": "true"}],
    )
    c.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_SECRET,
                              Permanent=True)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A custom message trigger that raises on CustomMessage_ForgotPassword makes ForgotPassword fail
    with UserLambdaValidationException and issue no reset code; the same request without the
    condition the function refuses delivers a code that ConfirmForgotPassword then recognises.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-custom-message.html
    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_ForgotPassword.html
    """
    c = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _role(ctx, iam)
    fn = ctx.unique_name("sim2real-cmsg-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}",
                                           max(20.0, min(90.0, _time_left(ctx) - 30))))
    fn_arn = _function(ctx, lam, fn, role_arn)

    pool_id = c.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cmsg-pool-"),
        AutoVerifiedAttributes=["email"],
        AccountRecoverySetting={"RecoveryMechanisms": [{"Priority": 1, "Name": "verified_email"}]},
        LambdaConfig={"CustomMessage": fn_arn},
        UserPoolTags=_TAGS,
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: c.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    pool_arn = c.describe_user_pool(UserPoolId=pool_id)["UserPool"]["Arn"]
    lam.add_permission(FunctionName=fn, StatementId="cognito-custom-message",
                       Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
                       SourceArn=pool_arn)
    client_id = c.create_user_pool_client(
        UserPoolId=pool_id, ClientName="reset-client", GenerateSecret=False,
    )["UserPoolClient"]["ClientId"]

    control = ctx.unique_name("sim2real-ctl-")
    target = ctx.unique_name("sim2real-tgt-")
    _user(c, pool_id, control)
    _user(c, pool_id, target)

    def confirm(username: str):
        return lambda: c.confirm_forgot_password(
            ClientId=client_id, Username=username, ConfirmationCode=_WRONG_CODE, Password=_SECRET)

    # Before any request, neither user has a reset code outstanding.
    got = _refusal(confirm(control))
    assert got == _NO_CODE, f"with no reset requested, expected {_NO_CODE!r}, got {got!r}"

    sent = c.forgot_password(ClientId=client_id, Username=control)["CodeDeliveryDetails"]
    assert (sent.get("DeliveryMedium"), sent.get("AttributeName")) == ("EMAIL", "email"), (
        f"the control reset was delivered as {sent!r}, expected EMAIL to the email attribute")
    got = _refusal(confirm(control))
    assert got == _WRONG, f"after a delivered reset, a wrong code gave {got!r}, expected {_WRONG!r}"

    got = _refusal(lambda: c.forgot_password(ClientId=client_id, Username=target,
                                             ClientMetadata={"gate": "closed"}))
    assert got == _REFUSED, f"the raising trigger gave {got!r}, expected {_REFUSED!r}"
    got = _refusal(confirm(target))
    assert got == _NO_CODE, (
        f"after the refused reset, ConfirmForgotPassword gave {got!r}; {_NO_CODE!r} means no code")
    status = c.admin_get_user(UserPoolId=pool_id, Username=target)["UserStatus"]
    assert status == "CONFIRMED", f"the refused reset left the user in status {status!r}"

    sent = c.forgot_password(ClientId=client_id, Username=target,
                             ClientMetadata={"gate": "open"})["CodeDeliveryDetails"]
    assert sent.get("DeliveryMedium") == "EMAIL", f"the reopened reset returned {sent!r}"
    got = _refusal(confirm(target))
    assert got == _WRONG, f"once the trigger allowed it, a wrong code gave {got!r}, not {_WRONG!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
