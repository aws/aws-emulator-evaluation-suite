"""custom-challenge-wrong-answer-fails-sign-in-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-challenge-wrong-answer-fails-sign-in-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

_RIGHT = "kestrel"
_HANDLER = f'''
def handler(event, context):
    source = event["triggerSource"]
    req, resp = event["request"], event["response"]
    if source == "DefineAuthChallenge_Authentication":
        history = req.get("session") or []
        if not history:
            resp.update(challengeName="CUSTOM_CHALLENGE", issueTokens=False,
                        failAuthentication=False)
        elif history[-1]["challengeResult"]:
            resp.update(issueTokens=True, failAuthentication=False)
        else:
            resp.update(issueTokens=False, failAuthentication=True)
    elif source == "CreateAuthChallenge_Authentication":
        resp["publicChallengeParameters"] = {{"prompt": "name the bird"}}
        resp["privateChallengeParameters"] = {{"answer": "{_RIGHT}"}}
        resp["challengeMetadata"] = "BIRD"
    elif source == "VerifyAuthChallengeResponse_Authentication":
        resp["answerCorrect"] = req["challengeAnswer"] == req["privateChallengeParameters"]["answer"]
    return event
'''
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(out)!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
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


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the trigger, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip()}, Timeout=5,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(2)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A wrong CUSTOM_CHALLENGE answer that the verify trigger grades false and the define trigger
    fails ends sign-in with NotAuthorizedException and no tokens; the right answer issues them.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-challenge.html
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-custauth-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-custauth-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pool = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-custauth-"),
                                UserPoolTags={"sim2real": CHECK})["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(FunctionName=fn, StatementId="cognito-triggers",
                       Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
                       SourceArn=pool["Arn"], SourceAccount=ctx.account)
    idp.update_user_pool(UserPoolId=pool_id, LambdaConfig={
        "DefineAuthChallenge": fn_arn,
        "CreateAuthChallenge": fn_arn,
        "VerifyAuthChallengeResponse": fn_arn,
    })
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="custom-signin",
        ExplicitAuthFlows=["ALLOW_CUSTOM_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = "riddle-solver"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user,
                                Password="Unused-For-Custom9!", Permanent=True)

    def _begin() -> dict:
        start = idp.initiate_auth(ClientId=client_id, AuthFlow="CUSTOM_AUTH",
                                  AuthParameters={"USERNAME": user})
        assert start.get("ChallengeName") == "CUSTOM_CHALLENGE", (
            f"CUSTOM_AUTH answered challenge {start.get('ChallengeName')!r}"
        )
        assert start["ChallengeParameters"].get("prompt") == "name the bird", (
            f"public challenge parameters were {start['ChallengeParameters']!r}"
        )
        return start

    wrong_start = _begin()
    got = _refusal(lambda: idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="CUSTOM_CHALLENGE", Session=wrong_start["Session"],
        ChallengeResponses={"USERNAME": user, "ANSWER": "sparrow"}))
    expected = ("NotAuthorizedException", "Incorrect username or password.")
    assert got == expected, f"a wrong custom answer gave {got!r}, expected {expected!r}"

    right_start = _begin()
    done = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="CUSTOM_CHALLENGE", Session=right_start["Session"],
        ChallengeResponses={"USERNAME": user, "ANSWER": _RIGHT})
    assert "ChallengeName" not in done, (
        f"the right answer led to a further challenge {done.get('ChallengeName')!r}"
    )
    me = idp.get_user(AccessToken=done["AuthenticationResult"]["AccessToken"])
    assert me["Username"] == user, f"the custom sign-in token belongs to {me['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
