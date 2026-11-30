"""admin-confirm-sign-up-post-confirmation-timeout-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-confirm-sign-up-post-confirmation-timeout-rejected"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda"]

_PASSWORD = "Amber-Field-Kite42"
# Longer than the 5 s Cognito allows a synchronous trigger, shorter than the function timeout.
_HOLD_S = 8

_SOURCE = f'''
import time

def handler(event, context):
    if (event["request"].get("clientMetadata") or {{}}).get("hold") == "long":
        time.sleep({_HOLD_S})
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


def _expect_error(fn):
    """(code, message) ``fn`` fails with; returning normally raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _bundle(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _post_confirmation_function(ctx, iam, lam, name):
    """The trigger function, run by a role with no permissions; returns its ARN."""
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
    archive = _bundle(_SOURCE)
    arn = None
    backoff = 1.0
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": archive}, Timeout=30, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # Until IAM propagates the new role, Lambda reports it cannot be assumed.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(backoff)
            backoff = min(backoff * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + max(10.0, min(120.0, _time_left(ctx) - 90))
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return arn
        assert state == "Pending", f"post confirmation function is {state!r}, not Active"
        assert time.monotonic() < deadline, "post confirmation function stayed Pending"
        time.sleep(1)


def _status(idp, pool_id, username):
    return idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """AdminConfirmSignUp fails with UnexpectedLambdaException when the post confirmation trigger
    overruns Cognito's 5 s limit, while a twin user confirmed through the same fast trigger succeeds;
    the failed call has still confirmed the user, who can then sign in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-post-confirmation.html
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-pcslow-")
    fn_arn = _post_confirmation_function(ctx, iam, lam, name)

    pool = idp.create_user_pool(
        PoolName=name, LambdaConfig={"PostConfirmation": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=name, StatementId="cognito-post-confirmation",
        Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
        SourceArn=pool["Arn"],
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="self-sign-up",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    control, subject = "prompt-joiner", "slow-joiner"
    for user in (control, subject):
        idp.sign_up(ClientId=client_id, Username=user, Password=_PASSWORD)
        assert _status(idp, pool_id, user) == "UNCONFIRMED", (
            f"{user!r} should await confirmation after SignUp, is {_status(idp, pool_id, user)!r}")

    # Positive control through the same trigger; retried only while the invoke permission
    # added a moment ago propagates.
    pause = 1.0
    for attempt in range(8):
        try:
            idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=control,
                                      ClientMetadata={"hold": "none"})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in (
                    "UserLambdaValidationException", "UnexpectedLambdaException") or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    assert _status(idp, pool_id, control) == "CONFIRMED", (
        f"the control user should be CONFIRMED, is {_status(idp, pool_id, control)!r}")

    got = _expect_error(lambda: idp.admin_confirm_sign_up(
        UserPoolId=pool_id, Username=subject, ClientMetadata={"hold": "long"},
    ))
    assert got == ("UnexpectedLambdaException",
                   "PostConfirmation invocation failed due to error Socket timeout while invoking "
                   "Lambda function."), (
        f"a post confirmation trigger past the limit should fail AdminConfirmSignUp, got {got!r}")
    # Confirmation is committed before the post confirmation trigger runs, so its failure
    # does not undo it.
    left = _status(idp, pool_id, subject)
    assert left == "CONFIRMED", (
        f"after the failed post confirmation trigger the user should be CONFIRMED, is {left!r}")
    signed_in = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": subject, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]
    me = idp.get_user(AccessToken=signed_in["AccessToken"])
    assert me["Username"] == subject, (
        f"the token from signing in resolved to {me['Username']!r}, expected {subject!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
