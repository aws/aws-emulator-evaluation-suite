"""forgot-password-custom-message-malformed-response-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "forgot-password-custom-message-malformed-response-rejected"
GROUP = "triggers"
SERVICES = ["cognito-idp"]

_PASSWORD = "Recover-Me-3w!Lp"
_NEW_PASSWORD = "Recover-Me-8z!Tk"
_UNRECOGNIZABLE = ("InvalidLambdaResponseException", "Unrecognizable lambda output")
_NO_CODE = ("ExpiredCodeException", "Invalid code provided, please request a code again.")
_WRONG_CODE = ("CodeMismatchException", "Invalid verification code provided, please try again.")

# The trigger shapes its answer from the caller's ClientMetadata: a well-formed custom
# recovery message, or a "response" that is a string instead of an object.
_HANDLER = """
def handler(event, context):
    if event.get("triggerSource") != "CustomMessage_ForgotPassword":
        return event
    shape = (event["request"].get("clientMetadata") or {}).get("answer")
    if shape == "string-response":
        event["response"] = "recovery requested"
    else:
        code = event["request"]["codeParameter"]
        event["response"]["emailSubject"] = "Account recovery"
        event["response"]["emailMessage"] = "Use " + code + " to choose a new password."
    return event
"""


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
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


def _trigger_function(ctx):
    """A Lambda function with an execution role that grants nothing; returns its ARN and name."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = ctx.unique_name("sim2real-behav-recovery-msg-")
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
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("recovery.py", _HANDLER)
    name = ctx.unique_name("sim2real-behav-recovery-msg-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    arn = None
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="recovery.handler",
                Code={"ZipFile": archive.getvalue()},
                Timeout=5,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(2 + 2 * attempt)
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn, name


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ForgotPassword is refused with InvalidLambdaResponseException, issuing no recovery code, when the
    custom message trigger returns a non-object response, and succeeds for the same user once the
    trigger answers well-formed.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-custom-message.html
    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_ForgotPassword.html
    """
    cip = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    fn_arn, fn_name = _trigger_function(ctx)

    pool = cip.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-recovery-msg-"),
        DeletionProtection="INACTIVE",
        AccountRecoverySetting={"RecoveryMechanisms": [{"Priority": 1, "Name": "verified_email"}]},
        LambdaConfig={"CustomMessage": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(
        _teardown(lambda: cip.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    lam.add_permission(
        FunctionName=fn_name,
        StatementId="user-pool-custom-message",
        Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com",
        SourceArn=pool["Arn"],
        SourceAccount=ctx.account,
    )
    client_id = cip.create_user_pool_client(
        UserPoolId=pool_id, ClientName="recovery-app"
    )["UserPoolClient"]["ClientId"]
    for user in ("recover-control", "recover-subject"):
        cip.admin_create_user(
            UserPoolId=pool_id,
            Username=user,
            MessageAction="SUPPRESS",
            UserAttributes=[
                {"Name": "email", "Value": "success@simulator.amazonses.com"},
                {"Name": "email_verified", "Value": "true"},
            ],
        )
        cip.admin_set_user_password(
            UserPoolId=pool_id, Username=user, Password=_PASSWORD, Permanent=True
        )

    def forgot(user, answer):
        return cip.forgot_password(
            ClientId=client_id, Username=user, ClientMetadata={"answer": answer}
        )

    def confirm(user):
        return cip.confirm_forgot_password(
            ClientId=client_id, Username=user, ConfirmationCode="000000", Password=_NEW_PASSWORD
        )

    control = forgot("recover-control", "well-formed")["CodeDeliveryDetails"]
    assert (control["DeliveryMedium"], control["AttributeName"]) == ("EMAIL", "email"), (
        f"ForgotPassword with a well-formed trigger answer delivered {control!r}"
    )

    refused = _refusal(lambda: forgot("recover-subject", "string-response"))
    assert refused == _UNRECOGNIZABLE, (
        f"ForgotPassword with a string trigger response answered {refused!r}, expected {_UNRECOGNIZABLE!r}"
    )
    # No recovery code was issued: a confirmation attempt is told to request one first.
    unissued = _refusal(lambda: confirm("recover-subject"))
    assert unissued == _NO_CODE, (
        f"ConfirmForgotPassword after the refused ForgotPassword answered {unissued!r}, "
        f"expected {_NO_CODE!r}"
    )

    restored = forgot("recover-subject", "well-formed")["CodeDeliveryDetails"]
    assert (restored["DeliveryMedium"], restored["AttributeName"]) == ("EMAIL", "email"), (
        f"ForgotPassword for the same user with a well-formed trigger answer delivered {restored!r}"
    )
    # Now a code is pending, so the same wrong-code attempt is a mismatch instead.
    issued = _refusal(lambda: confirm("recover-subject"))
    assert issued == _WRONG_CODE, (
        f"ConfirmForgotPassword after the restored ForgotPassword answered {issued!r}, "
        f"expected {_WRONG_CODE!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
