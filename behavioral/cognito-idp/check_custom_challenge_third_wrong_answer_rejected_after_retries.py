"""custom-challenge-third-wrong-answer-rejected-after-retries."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-challenge-third-wrong-answer-rejected-after-retries"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

_SOLUTION = "osprey"
# Define grants up to three CUSTOM_CHALLENGE rounds; Create publishes the round number it sees.
_TRIGGER = '''
def handler(event, context):
    kind = event["triggerSource"]
    request, response = event["request"], event["response"]
    rounds = request.get("session") or []
    if kind == "DefineAuthChallenge_Authentication":
        if rounds and rounds[-1]["challengeResult"]:
            response["issueTokens"], response["failAuthentication"] = True, False
        elif len(rounds) >= 3:
            response["issueTokens"], response["failAuthentication"] = False, True
        else:
            response["issueTokens"], response["failAuthentication"] = False, False
            response["challengeName"] = "CUSTOM_CHALLENGE"
    elif kind == "CreateAuthChallenge_Authentication":
        response["publicChallengeParameters"] = {"round": str(len(rounds) + 1)}
        response["privateChallengeParameters"] = {"solution": "%s"}
        response["challengeMetadata"] = "ROUND-" + str(len(rounds) + 1)
    elif kind == "VerifyAuthChallengeResponse_Authentication":
        expected = request["privateChallengeParameters"]["solution"]
        response["answerCorrect"] = request["challengeAnswer"] == expected
    return event
''' % _SOLUTION
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _refusal(call):
    """(code, message) the call is refused with; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted: {sorted(got)!r}")


def _gone_ok(undo, *codes: str):
    """Cleanup that tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _purge_log_group(logs, name: str) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + 90
    clean = 0
    while clean < 3:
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
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still reappears after 90 s")
            time.sleep(2)


def _package() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("trigger.py", _TRIGGER)
    return out.getvalue()


def _deploy(lam, name: str, role_arn: str) -> str:
    """Create the trigger function; a fresh role can take a few seconds to become assumable."""
    for attempt in range(8):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="trigger.handler",
                Code={"ZipFile": _package()}, Timeout=5, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the trigger function was never created")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A CUSTOM_AUTH flow whose define trigger allows three rounds answers each wrong answer with a new
    CUSTOM_CHALLENGE carrying the session history, refuses the third wrong one with
    NotAuthorizedException, and a right answer after one miss issues tokens."""
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-rounds-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    fn = ctx.unique_name("sim2real-rounds-")
    ctx.on_cleanup(lambda: _purge_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _deploy(lam, fn, role_arn)
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pool = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-rounds-"),
                                UserPoolTags={"sim2real": CHECK})["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    lam.add_permission(FunctionName=fn, StatementId="pool-triggers", Action="lambda:InvokeFunction",
                       Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
                       SourceAccount=ctx.account)
    idp.update_user_pool(UserPoolId=pool_id, LambdaConfig={
        "DefineAuthChallenge": fn_arn, "CreateAuthChallenge": fn_arn,
        "VerifyAuthChallengeResponse": fn_arn,
    })
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-rounds-app-"),
        ExplicitAuthFlows=["ALLOW_CUSTOM_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))
    user = ctx.unique_name("sim2real-rounds-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_gone_ok(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
                            "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password="Nb4%sKd7-Gv2hRw",
                                Permanent=True)

    def _answer(session, text):
        return idp.respond_to_auth_challenge(
            ClientId=client_id, ChallengeName="CUSTOM_CHALLENGE", Session=session,
            ChallengeResponses={"USERNAME": user, "ANSWER": text})

    def _start():
        # The first invocation can race the new resource policy; retry only that refusal.
        for attempt in range(6):
            try:
                return idp.initiate_auth(ClientId=client_id, AuthFlow="CUSTOM_AUTH",
                                         AuthParameters={"USERNAME": user})
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "UnexpectedLambdaException" or attempt == 5:
                    raise
                time.sleep(min(2 ** attempt, 8))
        raise AssertionError("CUSTOM_AUTH never started")

    step = _start()
    for expected_round in ("1", "2", "3"):
        assert step.get("ChallengeName") == "CUSTOM_CHALLENGE", (
            f"round {expected_round} answered {step.get('ChallengeName')!r}"
        )
        assert step["ChallengeParameters"].get("round") == expected_round, (
            f"round {expected_round} published {step['ChallengeParameters']!r}"
        )
        assert "AuthenticationResult" not in step, f"tokens during round {expected_round}"
        if expected_round != "3":
            step = _answer(step["Session"], "heron")
    got = _refusal(lambda: _answer(step["Session"], "heron"))
    assert got == ("NotAuthorizedException", "Incorrect username or password."), (
        f"the third wrong answer was refused with {got!r}"
    )

    retry = _start()
    second = _answer(retry["Session"], "heron")
    assert second["ChallengeParameters"].get("round") == "2", (
        f"after one miss the challenge published {second['ChallengeParameters']!r}"
    )
    done = _answer(second["Session"], _SOLUTION)
    assert "ChallengeName" not in done, f"the right answer led to {done.get('ChallengeName')!r}"
    me = idp.get_user(AccessToken=done["AuthenticationResult"]["AccessToken"])
    assert me["Username"] == user, "the custom sign-in issued tokens for a different user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
