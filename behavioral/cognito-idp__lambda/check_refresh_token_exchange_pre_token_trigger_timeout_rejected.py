"""refresh-token-exchange-pre-token-trigger-timeout-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refresh-token-exchange-pre-token-trigger-timeout-rejected"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda"]

_SECRET = "Quiet-Harbor-Lamp7"
# Cognito waits 5 s for a synchronous trigger; the function overruns that only on request.
_STALL_S = 8

_HANDLER = f'''
import time

def handler(event, context):
    meta = event["request"].get("clientMetadata") or {{}}
    if event.get("triggerSource") == "TokenGeneration_RefreshTokens" and meta.get("pace") == "slow":
        time.sleep({_STALL_S})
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


def _failure(fn):
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have failed but returned {result!r}")


def _package(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _deploy_trigger(ctx, iam, lam, name):
    """Create the trigger function and its permission-less role; return the function ARN."""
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
    payload = _package(_HANDLER)
    arn = None
    pause = 1.0
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": payload}, Timeout=30, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda cannot assume a role IAM has not propagated yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + max(10.0, min(120.0, _time_left(ctx) - 90))
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return arn
        assert state == "Pending", f"the trigger function went to {state!r} instead of Active"
        assert time.monotonic() < deadline, "the trigger function did not become Active in time"
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetTokensFromRefreshToken fails with UnexpectedLambdaException when the pre token generation
    trigger overruns Cognito's 5 s limit; the refresh token is not spent by the failure and the
    same exchange without the slow input then returns usable tokens.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-working-with-lambda-triggers.html
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-ptgslow-")
    trigger_arn = _deploy_trigger(ctx, iam, lam, name)

    pool = idp.create_user_pool(
        PoolName=name,
        LambdaConfig={"PreTokenGenerationConfig": {"LambdaVersion": "V1_0",
                                                   "LambdaArn": trigger_arn}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=name, StatementId="cognito-pre-token", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="rotating",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH"],
        RefreshTokenRotation={"Feature": "ENABLED", "RetryGracePeriodSeconds": 0},
    )["UserPoolClient"]["ClientId"]

    username = "refresh-holder"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_SECRET,
                                Permanent=True)

    # Sign-in runs the same trigger at full speed; it is retried while the just-added invoke
    # permission propagates.
    wait = 1.0
    for attempt in range(8):
        try:
            first = idp.admin_initiate_auth(
                UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
                AuthParameters={"USERNAME": username, "PASSWORD": _SECRET},
            )["AuthenticationResult"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in (
                    "UserLambdaValidationException", "UnexpectedLambdaException") or attempt == 7:
                raise
            time.sleep(wait)
            wait = min(wait * 2, 8.0)
    refresh = first["RefreshToken"]

    got = _failure(lambda: idp.get_tokens_from_refresh_token(
        RefreshToken=refresh, ClientId=client_id, ClientMetadata={"pace": "slow"},
    ))
    assert got == ("UnexpectedLambdaException",
                   "PreTokenGeneration invocation failed due to error Socket timeout while "
                   "invoking Lambda function."), (
        f"a pre token generation trigger that overruns the limit should fail the exchange, "
        f"got {got!r}")

    renewed = idp.get_tokens_from_refresh_token(
        RefreshToken=refresh, ClientId=client_id, ClientMetadata={"pace": "fast"},
    )["AuthenticationResult"]
    assert renewed.get("AccessToken") and renewed.get("IdToken"), (
        f"the exchange after the failure returned no tokens: {sorted(renewed)!r}")
    assert renewed.get("RefreshToken") and renewed["RefreshToken"] != refresh, (
        "with rotation enabled the successful exchange should hand back a new refresh token")
    me = idp.get_user(AccessToken=renewed["AccessToken"])
    assert me["Username"] == username, (
        f"the renewed access token resolved to user {me['Username']!r}, expected {username!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
