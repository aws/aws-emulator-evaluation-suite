"""resend-confirmation-code-custom-message-trigger-past-deadline-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resend-confirmation-code-custom-message-trigger-past-deadline-rejected"
GROUP = "rejection"
SERVICES = ["cognito-idp"]

_SIGNUP_SECRET = "Resend-Code-Pass-3917!"
_STALL = {"pace": "stall"}
_PROMPT = {"pace": "prompt"}

# Sleeps past the five seconds Cognito waits for a trigger when asked to stall.
_HANDLER = """
import time


def handler(event, context):
    meta = (event.get("request") or {}).get("clientMetadata") or {}
    if meta.get("pace") == "stall":
        time.sleep(8)
    return event
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str, tag: str) -> str:
    """CreateFunction, retried while the new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip()}, Timeout=15, MemorySize=128, Tags={"sim2real": tag},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError("Lambda never accepted the new execution role")


def _delivery(resp: dict) -> tuple:
    d = resp["CodeDeliveryDetails"]
    return d.get("DeliveryMedium"), d.get("AttributeName"), d.get("Destination")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ResendConfirmationCode fails with UnexpectedLambdaException when the custom message trigger
    answers past Cognito's deadline, leaving the user unconfirmed, while the same resend with a
    prompt trigger is delivered by email before and after the refusal.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-custom-message.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-working-with-lambda-triggers.html
    """
    # SignUp and ResendConfirmationCode are not idempotent: an SDK retry would resend them.
    idp = ctx.client("cognito-idp", config=Config(retries={"total_max_attempts": 1, "mode": "standard"}))
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-behav-resend-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-behav-resend-msg-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _create_function(lam, fn, role_arn, CHECK)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-resend-pool-"),
        AutoVerifiedAttributes=["email"],
        LambdaConfig={"CustomMessage": fn_arn},
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn, StatementId="cognito-custom-message", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="resend-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    user = ctx.unique_name("sim2real-resend-user-")
    # A labelled simulator mailbox per run keeps the per-recipient send limit out of the outcome.
    inbox = f"success+{ctx.unique_name('resend')}@simulator.amazonses.com"
    signed_up = idp.sign_up(
        ClientId=client_id, Username=user, Password=_SIGNUP_SECRET,
        UserAttributes=[{"Name": "email", "Value": inbox}], ClientMetadata=_PROMPT,
    )
    assert signed_up["UserConfirmed"] is False, f"sign-up reported {signed_up['UserConfirmed']!r}"
    medium, attribute, destination = _delivery(signed_up)
    assert (medium, attribute) == ("EMAIL", "email"), (
        f"the sign-up code went to {(medium, attribute)!r}, expected the email attribute by EMAIL"
    )
    assert destination and destination != inbox, (
        f"the delivery destination should be the masked address, got {destination!r}"
    )

    def resend(meta: dict) -> dict:
        return idp.resend_confirmation_code(ClientId=client_id, Username=user, ClientMetadata=meta)

    first = resend(_PROMPT)
    assert _delivery(first) == (medium, attribute, destination), (
        f"a resend with a prompt trigger reported {_delivery(first)!r}"
    )

    got = _refusal(lambda: resend(_STALL))
    want = ("UnexpectedLambdaException",
            "CustomMessage invocation failed due to error Socket timeout while invoking Lambda "
            "function.")
    assert got == want, f"a resend whose trigger answered past the deadline gave {got!r}"

    status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "UNCONFIRMED", f"after the failed resend the user reads as {status!r}"

    again = resend(_PROMPT)
    assert _delivery(again) == (medium, attribute, destination), (
        f"a prompt resend after the refusal reported {_delivery(again)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
