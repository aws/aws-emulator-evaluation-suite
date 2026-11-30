"""verify-auth-challenge-rejects-an-answer-unless-respond-client-metadata-vouches-for-it."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-auth-challenge-rejects-an-answer-unless-respond-client-metadata-vouches-for-it"
GROUP = "custom-auth"
SERVICES = ["cognito-idp", "lambda"]

# One handler serves define, create and verify; verify accepts an answer only when the
# clientMetadata it receives carries the same value.
_HANDLER = '''
def handler(event, context):
    source = event["triggerSource"]
    req = event["request"]
    session = req.get("session") or []
    if source == "DefineAuthChallenge_Authentication":
        if not session:
            event["response"].update(
                issueTokens=False, failAuthentication=False, challengeName="CUSTOM_CHALLENGE")
        else:
            ok = session[-1].get("challengeResult") is True
            event["response"].update(issueTokens=ok, failAuthentication=not ok)
    elif source == "CreateAuthChallenge_Authentication":
        event["response"]["challengeMetadata"] = "VOUCHED"
        event["response"]["publicChallengeParameters"] = {"hint": "vouched"}
        event["response"]["privateChallengeParameters"] = {"kind": "vouched"}
    else:
        vouched = (req.get("clientMetadata") or {}).get("vouch")
        event["response"]["answerCorrect"] = vouched is not None and vouched == req["challengeAnswer"]
    return event
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _guarded(undo, *gone: str):
    """Cleanup wrapper: the resource's own not-found codes mean done, anything else raises."""
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return go


def _drain_log_group(logs, name: str) -> None:
    """Deletes the function's log group until three reads in a row no longer find it."""
    deadline = time.monotonic() + 120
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
                raise AssertionError(f"log group {name} kept reappearing for 120 s")
            time.sleep(2)


def _zip_source(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _make_function(lam, name: str, role_arn: str) -> str:
    """Creates the function, retrying while the new role is not yet assumable by Lambda."""
    pause = 1.0
    for attempt in range(10):
        try:
            out = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip_source(_HANDLER)},
                Timeout=5, Tags={"sim2real": CHECK},
            )
            return out["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the answer was expected to be refused, but the call returned {out!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:e2e", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """AdminRespondToAuthChallenge ClientMetadata reaches the verify auth challenge trigger: an
    answer it vouches for signs in, and the same answer with no or other metadata is refused.
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-xsvc-vam-role-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-xsvc-vam-fn-")
    ctx.on_cleanup(lambda: _drain_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _make_function(lam, fn, role_arn)
    ctx.on_cleanup(_guarded(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-vam-pool-"),
        LambdaConfig={
            "DefineAuthChallenge": fn_arn,
            "CreateAuthChallenge": fn_arn,
            "VerifyAuthChallengeResponse": fn_arn,
        },
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_guarded(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    lam.add_permission(FunctionName=fn, StatementId="cognito-trigger", Action="lambda:InvokeFunction",
                       Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"])

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-vam-app",
        ExplicitAuthFlows=["ALLOW_CUSTOM_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    user = "vouched-user"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    answer = ctx.unique_name("a-")

    def _open():
        opened = idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="CUSTOM_AUTH",
            AuthParameters={"USERNAME": user}, ClientMetadata={"vouch": answer},
        )
        assert opened.get("ChallengeName") == "CUSTOM_CHALLENGE", f"flow opened with {opened!r}"
        return opened["Session"]

    def _answer(session, **extra):
        return idp.admin_respond_to_auth_challenge(
            UserPoolId=pool_id, ClientId=client_id, ChallengeName="CUSTOM_CHALLENGE",
            Session=session, ChallengeResponses={"USERNAME": user, "ANSWER": answer}, **extra,
        )

    # metadata sent only with AdminInitiateAuth is not what verify sees
    bare = _refusal(lambda: _answer(_open()))
    assert bare == ("NotAuthorizedException", "Incorrect username or password."), (
        f"an answer with no respond-time metadata gave {bare!r}"
    )
    other = _refusal(lambda: _answer(_open(), ClientMetadata={"vouch": answer + "-other"}))
    assert other == ("NotAuthorizedException", "Incorrect username or password."), (
        f"an answer with mismatched metadata gave {other!r}"
    )

    vouched = _answer(_open(), ClientMetadata={"vouch": answer})
    result = vouched.get("AuthenticationResult") or {}
    assert result.get("AccessToken"), f"the vouched answer issued no tokens: {sorted(vouched)!r}"
    me = idp.get_user(AccessToken=result["AccessToken"])
    assert me["Username"] == user, f"tokens belong to {me['Username']!r}, not {user!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
