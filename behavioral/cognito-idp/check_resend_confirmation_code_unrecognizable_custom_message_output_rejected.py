"""resend-confirmation-code-unrecognizable-custom-message-output-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resend-confirmation-code-unrecognizable-custom-message-output-rejected"
GROUP = "lambda-triggers"
SERVICES = ["cognito-idp"]

_PASSWORD = "Wb2-quarry-Signal-63!"

# The trigger answers with plain text when the caller's metadata asks for it, else with the event.
_HANDLER = (
    "def handler(event, context):\n"
    "    meta = (event.get('request') or {}).get('clientMetadata') or {}\n"
    "    if meta.get('reply') == 'text':\n"
    "        return 'not a trigger event'\n"
    "    return event\n"
)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but it returned {answer!r}")


def _guarded(undo, *gone_codes):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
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
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _function(ctx, iam, lam, logs):
    """A trigger function with an execution role and no extra grants; returns its ARN."""
    role_name = ctx.unique_name("sim2real-msg-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-msg-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    # A new role can take a few seconds to become assumable by Lambda.
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip()}, Timeout=5, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_guarded(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return fn, arn


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ResendConfirmationCode fails with InvalidLambdaResponseException when the custom message trigger
    returns something other than its event, and delivers by email when the same trigger returns it.
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    fn, fn_arn = _function(ctx, ctx.client("iam"), lam, ctx.client("logs"))

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-msg-pool-"),
        AutoVerifiedAttributes=["email"],
        Policies={"PasswordPolicy": {"MinimumLength": 8}},
        LambdaConfig={"CustomMessage": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_guarded(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn, StatementId="cognito-custom-message", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-app-")
    )["UserPoolClient"]["ClientId"]

    username = "birch-reader"
    # A labelled simulator mailbox per run keeps per-destination send limits out of the outcome.
    mailbox = f"success+{ctx.unique_name('r')}@simulator.amazonses.com"
    signed = idp.sign_up(
        ClientId=client_id, Username=username, Password=_PASSWORD,
        UserAttributes=[{"Name": "email", "Value": mailbox}],
    )
    assert signed["CodeDeliveryDetails"]["DeliveryMedium"] == "EMAIL", (
        f"sign-up through the event-returning trigger reported {signed['CodeDeliveryDetails']!r}"
    )

    def resend(reply):
        return idp.resend_confirmation_code(
            ClientId=client_id, Username=username, ClientMetadata={"reply": reply}
        )

    got = _refusal(lambda: resend("text"))
    assert got == ("InvalidLambdaResponseException", "Unrecognizable lambda output"), (
        f"a resend whose trigger returned plain text answered {got!r}"
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "UNCONFIRMED", f"the refused resend left the user {status!r}"

    after = resend("event")["CodeDeliveryDetails"]
    assert (after["DeliveryMedium"], after["AttributeName"]) == ("EMAIL", "email"), (
        f"the identical resend after the refusal reported {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
