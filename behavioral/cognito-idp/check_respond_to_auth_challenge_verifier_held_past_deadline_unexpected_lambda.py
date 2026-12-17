"""respond-to-auth-challenge-verifier-held-past-deadline-unexpected-lambda."""
from __future__ import annotations

import io
import json
import secrets
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "respond-to-auth-challenge-verifier-held-past-deadline-unexpected-lambda"
GROUP = "trigger-response-validation"
SERVICES = ["cognito-idp"]

_PHRASE = "copper-meadow-42"
_HELD = (
    "UnexpectedLambdaException",
    "VerifyAuthChallengeResponse invocation failed due to error Socket timeout while invoking Lambda function.",
)

# One function answers all three custom-auth triggers; HOLD_S on the function delays only the
# verifier, past the five seconds Cognito waits for a trigger.
_SOURCE = """
import os
import time

PHRASE = %r


def handler(event, context):
    kind = event["triggerSource"]
    req, out = event["request"], event["response"]
    if kind == "DefineAuthChallenge_Authentication":
        history = req.get("session") or []
        passed = bool(history) and history[-1].get("challengeResult") is True
        out["issueTokens"] = passed
        out["failAuthentication"] = not passed and len(history) >= 2
        if not passed and len(history) < 2:
            out["challengeName"] = "CUSTOM_CHALLENGE"
    elif kind == "CreateAuthChallenge_Authentication":
        out["publicChallengeParameters"] = {"ask": "phrase"}
        out["privateChallengeParameters"] = {"phrase": PHRASE}
        out["challengeMetadata"] = "PHRASE"
    elif kind == "VerifyAuthChallengeResponse_Authentication":
        time.sleep(float(os.environ.get("HOLD_S", "0")))
        out["answerCorrect"] = req.get("challengeAnswer") == req["privateChallengeParameters"]["phrase"]
    return event
""" % (_PHRASE,)


def _refused(fn):
    """(code, message) of the ClientError fn raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0, budget_s: float = 90.0) -> None:
    """Delete log group name until several consecutive reads find it absent."""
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


def _set_hold(lam, fn_name: str, seconds: str) -> None:
    lam.update_function_configuration(FunctionName=fn_name, Environment={"Variables": {"HOLD_S": seconds}})
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    held = lam.get_function_configuration(FunctionName=fn_name)["Environment"]["Variables"]["HOLD_S"]
    assert held == seconds, f"the trigger's HOLD_S reads {held!r} after setting {seconds!r}"


def _trigger(ctx) -> tuple[str, str]:
    """A role with no permissions, then the trigger function under it; returns (name, ARN)."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-behav-ca-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("trigger.py", _SOURCE)
    fn_name = ctx.unique_name("sim2real-behav-ca-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    # A just-created role is briefly not assumable by Lambda: retry that one refusal, boundedly.
    for attempt in range(10):
        try:
            # The function may run 20 s, so the deadline that cuts the verifier off is Cognito's.
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.12", Handler="trigger.handler", Role=role_arn,
                Code={"ZipFile": archive.getvalue()}, Timeout=20, MemorySize=128,
                Environment={"Variables": {"HOLD_S": "0"}}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(1.5 * (attempt + 1))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn_name, fn_arn


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """RespondToAuthChallenge fails with UnexpectedLambdaException when the verify trigger runs past
    Cognito's five-second deadline, and the same answer signs in once the trigger answers promptly.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-working-with-lambda-triggers.html
    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_RespondToAuthChallenge.html
    """
    idp, lam = ctx.client("cognito-idp"), ctx.client("lambda")
    fn_name, fn_arn = _trigger(ctx)
    triggers = {"DefineAuthChallenge": fn_arn, "CreateAuthChallenge": fn_arn, "VerifyAuthChallengeResponse": fn_arn}
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-ca-pool-"), LambdaConfig=triggers, UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_name, StatementId="cognito-triggers", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-behav-ca-app-"),
        ExplicitAuthFlows=["ALLOW_CUSTOM_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = ctx.unique_name("sim2real-behav-ca-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=user, Password="Ca-" + secrets.token_hex(12) + "!M2", Permanent=True,
    )

    def open_challenge() -> str:
        started = idp.initiate_auth(ClientId=app, AuthFlow="CUSTOM_AUTH", AuthParameters={"USERNAME": user})
        assert started.get("ChallengeName") == "CUSTOM_CHALLENGE", f"CUSTOM_AUTH opened {started!r}"
        assert started.get("ChallengeParameters", {}).get("ask") == "phrase", (
            f"the challenge did not carry the trigger's public parameters: {started.get('ChallengeParameters')!r}"
        )
        return started["Session"]

    def respond(session: str) -> dict:
        return idp.respond_to_auth_challenge(
            ClientId=app, ChallengeName="CUSTOM_CHALLENGE", Session=session,
            ChallengeResponses={"USERNAME": user, "ANSWER": _PHRASE},
        )

    def signed_in_as(result: dict) -> str:
        return idp.get_user(AccessToken=result["AuthenticationResult"]["AccessToken"])["Username"]

    who = signed_in_as(respond(open_challenge()))
    assert who == user, f"with a prompt verifier the tokens name {who!r}, not the user"

    _set_hold(lam, fn_name, "8")
    held_session = open_challenge()
    got = _refused(lambda: respond(held_session))
    assert got == _HELD, f"a verifier held past the trigger deadline gave {got!r}"
    after = _refused(lambda: respond(held_session))
    assert after == ("NotAuthorizedException", "Invalid session for the user."), (
        f"answering again on the session the held verifier failed gave {after!r}"
    )

    _set_hold(lam, fn_name, "0")
    who = signed_in_as(respond(open_challenge()))
    assert who == user, f"once the verifier answered promptly again the tokens name {who!r}, not the user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
