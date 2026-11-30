"""admin-respond-to-auth-challenge-malformed-verify-trigger-reply-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-respond-to-auth-challenge-malformed-verify-trigger-reply-rejected"
GROUP = "custom-auth"
SERVICES = ["cognito-idp"]

_PASSWORD = "Hb5*orchard-Tide"
_USER = "challenged-user"

# One function serves all three custom-auth triggers. The verify step answers a boolean for an
# ordinary answer and a string where a boolean is required for the answer "garbled".
_HANDLER = """
def handler(event, context):
    source = event["triggerSource"]
    req = event["request"]
    res = event["response"]
    if source == "DefineAuthChallenge_Authentication":
        history = req.get("session") or []
        if not history:
            res["challengeName"] = "CUSTOM_CHALLENGE"
            res["issueTokens"] = False
            res["failAuthentication"] = False
        elif history[-1].get("challengeResult"):
            res["issueTokens"] = True
            res["failAuthentication"] = False
        else:
            res["issueTokens"] = False
            res["failAuthentication"] = True
    elif source == "CreateAuthChallenge_Authentication":
        res["publicChallengeParameters"] = {"prompt": "name the secret word"}
        res["privateChallengeParameters"] = {"word": "lantern"}
        res["challengeMetadata"] = "SECRET_WORD"
    elif source == "VerifyAuthChallengeResponse_Authentication":
        answer = req.get("challengeAnswer")
        if answer == "garbled":
            res["answerCorrect"] = "perhaps"
        else:
            res["answerCorrect"] = answer == req["privateChallengeParameters"]["word"]
    return event
"""


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup that returns only on the resource's own not-found codes and raises otherwise."""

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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _function(ctx) -> str:
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_name = ctx.unique_name("sim2real-custauth-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    fn_name = ctx.unique_name("sim2real-custauth-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fn_name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": buf.getvalue()},
                Timeout=5,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # a new role is not assumable by Lambda until IAM propagates it
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException")
    )
    deadline = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) / 3))
    while lam.get_function_configuration(FunctionName=fn_name)["State"] != "Active":
        assert time.monotonic() < deadline, "the trigger function never became Active"
        time.sleep(2)
    return arn


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """AdminRespondToAuthChallenge whose VerifyAuthChallengeResponse trigger replies with a
    non-boolean answerCorrect is refused with InvalidLambdaResponseException and issues no tokens.
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    fn_arn = _function(ctx)
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-custauth-"),
        UserPoolTags={"sim2real": CHECK},
        LambdaConfig={
            "DefineAuthChallenge": fn_arn,
            "CreateAuthChallenge": fn_arn,
            "VerifyAuthChallengeResponse": fn_arn,
        },
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    lam.add_permission(
        FunctionName=fn_arn,
        StatementId="cognito-triggers",
        Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com",
        SourceArn=pool["Arn"],
        SourceAccount=ctx.account,
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="custauth-app",
        ExplicitAuthFlows=["ALLOW_CUSTOM_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )
    idp.admin_create_user(UserPoolId=pool_id, Username=_USER, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _teardown(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=_USER),
            "UserNotFoundException",
        )
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=_USER, Password=_PASSWORD, Permanent=True
    )

    def challenge() -> str:
        start = idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="CUSTOM_AUTH",
            AuthParameters={"USERNAME": _USER},
        )
        assert start.get("ChallengeName") == "CUSTOM_CHALLENGE", (
            f"CUSTOM_AUTH started with challenge {start.get('ChallengeName')!r}"
        )
        assert start["ChallengeParameters"].get("prompt") == "name the secret word", (
            f"the public challenge parameters are {start['ChallengeParameters']!r}"
        )
        return start["Session"]

    def answer(session: str, word: str):
        return idp.admin_respond_to_auth_challenge(
            UserPoolId=pool_id,
            ClientId=client_id,
            ChallengeName="CUSTOM_CHALLENGE",
            Session=session,
            ChallengeResponses={"USERNAME": _USER, "ANSWER": word},
        )

    def signed_in_as(reply) -> str:
        assert "AuthenticationResult" in reply, f"the reply carried no tokens: {sorted(reply)!r}"
        token = reply["AuthenticationResult"]["AccessToken"]
        return idp.get_user(AccessToken=token)["Username"]

    control = signed_in_as(answer(challenge(), "lantern"))
    assert control == _USER, f"the control's token belongs to {control!r}"

    session = challenge()
    got = _refusal(lambda: answer(session, "garbled"))
    assert got == ("InvalidLambdaResponseException", "Unrecognizable lambda output"), (
        f"a non-boolean answerCorrect answered {got!r}"
    )
    spent = _refusal(lambda: answer(session, "lantern"))
    assert spent == ("NotAuthorizedException", "Invalid session for the user."), (
        f"the correct answer on the session the refusal ended answered {spent!r}"
    )

    restored = signed_in_as(answer(challenge(), "lantern"))
    assert restored == _USER, f"a fresh challenge's token belongs to {restored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
