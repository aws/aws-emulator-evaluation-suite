"""respond-to-auth-challenge-malformed-verify-trigger-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "respond-to-auth-challenge-malformed-verify-trigger-rejected"
GROUP = "custom-auth"
SERVICES = ["cognito-idp"]

_TAG = {"sim2real": "respond-to-auth-challenge-malformed-verify-trigger-rejected"}

# One handler serves all three custom-auth triggers. The verify step answers with a string
# where a boolean is required whenever the answer is "garbled".
_HANDLER = '''
def handler(event, context):
    source = event["triggerSource"]
    req, resp = event["request"], event["response"]
    if source == "DefineAuthChallenge_Authentication":
        session = req.get("session") or []
        if not session:
            resp.update(challengeName="CUSTOM_CHALLENGE", issueTokens=False,
                        failAuthentication=False)
        elif session[-1].get("challengeResult"):
            resp.update(issueTokens=True, failAuthentication=False)
        else:
            resp.update(issueTokens=False, failAuthentication=True)
    elif source == "CreateAuthChallenge_Authentication":
        resp.update(publicChallengeParameters={"hint": "a light source"},
                    privateChallengeParameters={"answer": "lantern"},
                    challengeMetadata="WORD")
    elif source == "VerifyAuthChallengeResponse_Authentication":
        answer = req.get("challengeAnswer")
        if answer == "garbled":
            resp["answerCorrect"] = "perhaps"
        else:
            resp["answerCorrect"] = answer == req["privateChallengeParameters"]["answer"]
    return event
'''


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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
    """Delete ``name`` until several consecutive reads find it absent; raise if it keeps coming back."""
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
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _function(ctx):
    """A trigger function whose role carries no permissions beyond being assumable."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-trig-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("index.py", _HANDLER)
    name = ctx.unique_name("sim2real-trig-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=5, Tags=_TAG,
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A verify-challenge trigger answering a non-boolean answerCorrect fails RespondToAuthChallenge
    with InvalidLambdaResponseException and issues no tokens; a well-formed answer signs in."""
    idp, lam = ctx.client("cognito-idp"), ctx.client("lambda")
    fn_name, fn_arn = _function(ctx)
    triggers = {"DefineAuthChallenge": fn_arn, "CreateAuthChallenge": fn_arn,
                "VerifyAuthChallengeResponse": fn_arn}
    pool = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-custom-"),
                                LambdaConfig=triggers, UserPoolTags=_TAG)["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(FunctionName=fn_name, StatementId="userpool", Action="lambda:InvokeFunction",
                       Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
                       SourceAccount=ctx.account)
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-custom-app",
        ExplicitAuthFlows=["ALLOW_CUSTOM_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("sim2real-u-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username,
                                Password="Wx5!tGh8#Bq3mZr6", Permanent=True)

    def challenge():
        """Start custom auth, waiting out the invoke permission's propagation to Cognito."""
        for attempt in range(8):
            try:
                started = idp.initiate_auth(ClientId=client_id, AuthFlow="CUSTOM_AUTH",
                                            AuthParameters={"USERNAME": username})
                break
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "UnexpectedLambdaException" or attempt == 7:
                    raise
                time.sleep(min(2 ** attempt, 10))
        assert started["ChallengeName"] == "CUSTOM_CHALLENGE", f"sign-in started with {started!r}"
        assert started["ChallengeParameters"]["hint"] == "a light source", (
            f"the challenge carried {started['ChallengeParameters']!r}")
        return started["Session"]

    def respond(session, answer):
        return idp.respond_to_auth_challenge(
            ClientId=client_id, ChallengeName="CUSTOM_CHALLENGE", Session=session,
            ChallengeResponses={"USERNAME": username, "ANSWER": answer},
        )

    first = respond(challenge(), "lantern")
    assert "AuthenticationResult" in first, f"the right answer did not sign in: {first!r}"

    got = _refusal(lambda: respond(challenge(), "garbled"))
    expected = ("InvalidLambdaResponseException", "Unrecognizable lambda output")
    assert got == expected, f"a non-boolean answerCorrect answered {got!r}"

    again = respond(challenge(), "lantern")
    tokens = again["AuthenticationResult"]
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == username, f"the token issued after the refusal names {me['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
