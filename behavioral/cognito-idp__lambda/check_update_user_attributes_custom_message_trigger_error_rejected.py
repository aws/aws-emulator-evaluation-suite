"""update-user-attributes-custom-message-trigger-error-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-user-attributes-custom-message-trigger-error-rejected"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda"]

_SECRET = "Gr33n-Lantern-Walk!"
_FIRST_MAIL = "ooto@simulator.amazonses.com"
_SECOND_MAIL = "success@simulator.amazonses.com"
_THIRD_MAIL = "ooto@simulator.amazonses.com"
_REASON = "mailbox change refused by policy"

_HANDLER = f'''
def handler(event, context):
    meta = event["request"].get("clientMetadata") or {{}}
    if meta.get("verdict") == "deny":
        raise RuntimeError("{_REASON}")
    return event
'''


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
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


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _make_function(ctx, iam, lam, name):
    """A trigger function under a role it owns; the role carries no permissions."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    code = _zip(_HANDLER)
    fn_arn = None
    delay = 1.0
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": code}, Timeout=5, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + max(10.0, min(120.0, _time_left(ctx) - 60))
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return fn_arn
        assert state == "Pending", f"trigger function reached state {state!r}, not Active"
        assert time.monotonic() < deadline, "trigger function never became Active"
        time.sleep(1)


def _mail(idp, pool_id, username):
    attrs = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
    found = {a["Name"]: a["Value"] for a in attrs}
    return found.get("email"), found.get("email_verified")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A CustomMessage trigger that raises while UpdateUserAttributes changes the email fails the call
    with UserLambdaValidationException naming the trigger's error, yet the new email is already
    stored unverified; a later change without the refusing input succeeds and sends a code."""
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-cmsg-")
    fn_arn = _make_function(ctx, iam, lam, name)

    pool = idp.create_user_pool(
        PoolName=name,
        AutoVerifiedAttributes=["email"],
        LambdaConfig={"CustomMessage": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=name, StatementId="cognito-custom-message", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="mail-change",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = "mail-changer"
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _FIRST_MAIL},
                        {"Name": "email_verified", "Value": "true"}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_SECRET,
                                Permanent=True)
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _SECRET},
    )["AuthenticationResult"]["AccessToken"]

    # Positive control through the same trigger; the first invocations may still meet the
    # just-added invoke permission propagating, so they are retried a bounded number of times.
    delay = 1.0
    for attempt in range(8):
        try:
            sent = idp.update_user_attributes(
                AccessToken=token, UserAttributes=[{"Name": "email", "Value": _SECOND_MAIL}],
            )
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("UserLambdaValidationException", "UnexpectedLambdaException") \
                    or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    deliveries = sent.get("CodeDeliveryDetailsList")
    assert deliveries and deliveries[0].get("AttributeName") == "email" \
        and deliveries[0].get("DeliveryMedium") == "EMAIL", (
            f"changing the email should send a verification code by EMAIL, got {deliveries!r}")
    assert _mail(idp, pool_id, username) == (_SECOND_MAIL, "false"), (
        f"after the accepted change the user's email was {_mail(idp, pool_id, username)!r}")

    # The one broken thing: the trigger refuses this request.
    got = _refusal(lambda: idp.update_user_attributes(
        AccessToken=token, UserAttributes=[{"Name": "email", "Value": _THIRD_MAIL}],
        ClientMetadata={"verdict": "deny"},
    ))
    assert got == ("UserLambdaValidationException", f"CustomMessage failed with error {_REASON}."), (
        f"a raising CustomMessage trigger should refuse UpdateUserAttributes, got {got!r}")
    # The attribute is written before the verification message is built, so the failed
    # message does not roll the change back.
    after = _mail(idp, pool_id, username)
    assert after == (_THIRD_MAIL, "false"), (
        f"after the trigger failure the email should already be {_THIRD_MAIL!r} and unverified, "
        f"got {after!r}")

    # Restored: the same trigger, without the refusing metadata, lets a further change through.
    again = idp.update_user_attributes(
        AccessToken=token, UserAttributes=[{"Name": "email", "Value": _SECOND_MAIL}],
        ClientMetadata={"verdict": "allow"},
    )
    resent = again.get("CodeDeliveryDetailsList")
    assert resent and resent[0].get("DeliveryMedium") == "EMAIL", (
        f"the allowed change should send its code by EMAIL, got {resent!r}")
    final = _mail(idp, pool_id, username)
    assert final == (_SECOND_MAIL, "false"), (
        f"the allowed change should set the email to {_SECOND_MAIL!r} unverified, got {final!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
