"""get-user-attribute-verification-code-rejected-when-custom-message-trigger-raises."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-user-attribute-verification-code-rejected-when-custom-message-trigger-raises"
GROUP = "error-semantics"
SERVICES = ["cognito-idp", "lambda", "iam", "logs"]

_PASSWORD = "Copper-Kettle-58!"
_MAILBOX = "success@simulator.amazonses.com"
_REASON = "verification mail is paused for this tenant"

_RAISING_HANDLER = f"""
def handler(event, context):
    raise RuntimeError("{_REASON}")
"""

_COMPOSING_HANDLER = """
import json


def handler(event, context):
    if event["triggerSource"] == "CustomMessage_VerifyUserAttribute":
        code = event["request"]["codeParameter"]
        event["response"]["emailSubject"] = "Confirm your address"
        event["response"]["emailMessage"] = "Your confirmation code is " + code
    print(json.dumps({"composed": event["triggerSource"],
                      "for": event["request"]["userAttributes"].get("email")}))
    return event
"""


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise if it keeps returning."""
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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _wait_s(ctx, cap: float) -> float:
    """A wait bounded by ``cap`` and by the time the runner leaves this check, with a floor."""
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 30.0))


def _composed_records(logs, group: str, budget_s: float) -> list:
    """The JSON records the composing handler printed to ``group``, polled until one appears."""
    deadline = time.monotonic() + budget_s
    while True:
        found = []
        for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
            for event in page["events"]:
                line = event["message"].strip()
                if line.startswith('{"composed"'):
                    found.append(json.loads(line))
        if found or time.monotonic() > deadline:
            return found
        time.sleep(3)


def _archive(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("mailer.py", source)
    return buf.getvalue()


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _email_verified(idp, pool_id: str, username: str):
    attrs = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
    return {a["Name"]: a["Value"] for a in attrs}.get("email_verified")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetUserAttributeVerificationCode fails with UserLambdaValidationException naming the error a
    custom message trigger raised, and sends the code again, invoking the same trigger with the
    verify-attribute event, once that trigger composes the message.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-custom-message.html
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cmraise-"),
        UserPoolTags={"sim2real": "custom-message-raise"},
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="profile-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = "profile-owner"
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _MAILBOX},
                        {"Name": "email_verified", "Value": "false"}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)
    token = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]["AccessToken"]

    def request_code():
        return idp.get_user_attribute_verification_code(AccessToken=token, AttributeName="email")

    first = request_code()["CodeDeliveryDetails"]
    assert (first["AttributeName"], first["DeliveryMedium"]) == ("email", "EMAIL"), (
        f"a code for the email attribute was delivered as {first!r}"
    )

    role_name = ctx.unique_name("sim2real-cmraise-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "custom-message-raise"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-cmraise-fn-")
    group = f"/aws/lambda/{fn_name}"
    logs.create_log_group(logGroupName=group, tags={"sim2real": "custom-message-raise"})
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    group_arn = next(g["arn"] for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
                     if g["logGroupName"] == group)
    writes = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": group_arn}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="write-own-log-group",
                        PolicyDocument=json.dumps(writes))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=role_name, PolicyName="write-own-log-group"), "NoSuchEntity"))
    for attempt in range(8):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="mailer.handler", Code={"ZipFile": _archive(_RAISING_HANDLER)},
                Timeout=5, Tags={"sim2real": "custom-message-raise"},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created execution role is not assumable by Lambda at once.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    lam.add_permission(
        FunctionName=fn_name, StatementId="user-pool-invoke", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool_arn,
    )
    idp.update_user_pool(UserPoolId=pool_id, LambdaConfig={"CustomMessage": fn_arn})

    refused = _refusal(request_code)
    assert refused == ("UserLambdaValidationException", f"CustomMessage failed with error {_REASON}."), (
        f"requesting a code through a raising custom message trigger answered {refused!r}"
    )
    assert _email_verified(idp, pool_id, username) == "false", (
        "the email attribute's verified flag changed after the refused request: "
        f"{_email_verified(idp, pool_id, username)!r}"
    )

    lam.update_function_code(FunctionName=fn_name, ZipFile=_archive(_COMPOSING_HANDLER))
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    again = request_code()["CodeDeliveryDetails"]
    assert (again["AttributeName"], again["DeliveryMedium"]) == ("email", "EMAIL"), (
        f"after the trigger composes the message the code was delivered as {again!r}"
    )
    # Only the updated trigger, invoked by Cognito for this request, prints these records.
    composed = _composed_records(logs, group, _wait_s(ctx, 180.0))
    expected = {"composed": "CustomMessage_VerifyUserAttribute", "for": _MAILBOX}
    assert composed and all(r == expected for r in composed), (
        f"the updated custom message trigger logged {composed!r}, expected at least one {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
