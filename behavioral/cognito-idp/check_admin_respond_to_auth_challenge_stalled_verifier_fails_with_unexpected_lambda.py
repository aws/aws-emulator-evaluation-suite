"""admin-respond-to-auth-challenge-stalled-verifier-fails-with-unexpected-lambda."""
from __future__ import annotations

import io
import json
import secrets
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-respond-to-auth-challenge-stalled-verifier-fails-with-unexpected-lambda"
GROUP = "trigger-response-validation"
SERVICES = ["cognito-idp"]

_ANSWER = "harbor-lantern-7"

# One function serves the three custom-auth triggers. The verifier holds its answer past the
# five-second trigger deadline only when the caller's ClientMetadata asks it to.
_HANDLER = """
import time
ANSWER = %r
def handler(event, context):
    source = event["triggerSource"]
    request = event["request"]
    response = event.setdefault("response", {})
    if source == "DefineAuthChallenge_Authentication":
        rounds = request.get("session") or []
        if rounds and rounds[-1].get("challengeResult"):
            response.update(issueTokens=True, failAuthentication=False)
        elif len(rounds) >= 3:
            response.update(issueTokens=False, failAuthentication=True)
        else:
            response.update(issueTokens=False, failAuthentication=False,
                            challengeName="CUSTOM_CHALLENGE")
    elif source == "CreateAuthChallenge_Authentication":
        response["publicChallengeParameters"] = {"prompt": "passphrase"}
        response["privateChallengeParameters"] = {"answer": ANSWER}
        response["challengeMetadata"] = "PASSPHRASE"
    elif source == "VerifyAuthChallengeResponse_Authentication":
        if (request.get("clientMetadata") or {}).get("pace") == "stall":
            time.sleep(9)
        response["answerCorrect"] = request.get("challengeAnswer") == ANSWER
    return event
""" % (_ANSWER,)


def _refusal(fn):
    """The (code, message) of the ClientError fn raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _teardown(undo, *not_found):
    """A cleanup running undo(); only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _challenge_function(ctx):
    """A role Lambda can assume (no permissions) and the custom-auth function; returns its ARN."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = ctx.unique_name("sim2real-cauth-role-")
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

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    name = ctx.unique_name("sim2real-cauth-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    # A new role is not assumable by Lambda at once; retry only that refusal, a bounded number of times.
    for attempt in range(10):
        try:
            # The function's own timeout outlasts the stall, so the deadline that ends it is Cognito's.
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, Timeout=30, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A verify-auth-challenge trigger that answers past Cognito's five-second deadline fails
    AdminRespondToAuthChallenge with UnexpectedLambdaException and issues no tokens, while a prompt
    verifier signs the same user in with the same answer.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/troubleshooting.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-working-with-lambda-triggers.html
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    fn_arn = _challenge_function(ctx)

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cauth-pool-"),
        LambdaConfig={
            "DefineAuthChallenge": fn_arn,
            "CreateAuthChallenge": fn_arn,
            "VerifyAuthChallengeResponse": fn_arn,
        },
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="cognito-custom-auth", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-cauth-app-"),
        ExplicitAuthFlows=["ALLOW_CUSTOM_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("sim2real-cauth-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=f"Aa1!{secrets.token_urlsafe(18)}", Permanent=True,
    )

    def challenge():
        started = idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="CUSTOM_AUTH", AuthParameters={"USERNAME": username},
        )
        assert started.get("ChallengeName") == "CUSTOM_CHALLENGE", f"CUSTOM_AUTH started with {started!r}"
        return started["Session"]

    def answer(session, **extra):
        return idp.admin_respond_to_auth_challenge(
            UserPoolId=pool_id, ClientId=client_id, ChallengeName="CUSTOM_CHALLENGE", Session=session,
            ChallengeResponses={"USERNAME": username, "ANSWER": _ANSWER}, **extra,
        )

    # Positive control: a prompt verifier accepts the answer and the tokens name the user.
    granted = answer(challenge())
    token = granted["AuthenticationResult"]["AccessToken"]
    me = idp.get_user(AccessToken=token)["Username"]
    assert me == username, f"the control sign-in's access token names {me!r}, not the user"

    stalled = challenge()
    refused = _refusal(lambda: answer(stalled, ClientMetadata={"pace": "stall"}))
    assert refused == (
        "UnexpectedLambdaException",
        "VerifyAuthChallengeResponse invocation failed due to error Socket timeout while invoking Lambda function.",
    ), f"a verifier answering past the trigger deadline gave {refused!r}"
    reused = _refusal(lambda: answer(stalled))
    assert reused == ("NotAuthorizedException", "Invalid session for the user."), (
        f"answering again on the session the stall failed gave {reused!r}"
    )

    # Restore: the identical answer with a prompt verifier signs in again on a new challenge.
    again = answer(challenge())
    token = again["AuthenticationResult"]["AccessToken"]
    me = idp.get_user(AccessToken=token)["Username"]
    assert me == username, f"after the stall the access token names {me!r}, not the user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
