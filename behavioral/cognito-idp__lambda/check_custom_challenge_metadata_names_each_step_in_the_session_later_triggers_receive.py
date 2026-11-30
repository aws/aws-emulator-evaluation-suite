"""custom-challenge-metadata-names-each-step-in-the-session-later-triggers-receive."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-challenge-metadata-names-each-step-in-the-session-later-triggers-receive"
GROUP = "custom-auth"
SERVICES = ["cognito-idp", "lambda"]

# One handler serves define, create and verify: each round's challenge is named in
# challengeMetadata, and later rounds read those names back from the session.
_HANDLER = '''
import json

def handler(event, context):
    source = event["triggerSource"]
    req = event["request"]
    names = [s.get("challengeMetadata") for s in req.get("session") or []]
    if source == "DefineAuthChallenge_Authentication":
        results = [s.get("challengeResult") for s in req.get("session") or []]
        if results and results[-1] is not True:
            event["response"].update(issueTokens=False, failAuthentication=True)
        elif len(names) < 2:
            event["response"].update(
                issueTokens=False, failAuthentication=False, challengeName="CUSTOM_CHALLENGE")
        else:
            granted = names == ["STEP-1", "STEP-2"]
            event["response"].update(issueTokens=granted, failAuthentication=not granted)
    elif source == "CreateAuthChallenge_Authentication":
        step = len(names) + 1
        event["response"]["challengeMetadata"] = "STEP-%d" % step
        event["response"]["publicChallengeParameters"] = {"earlier": json.dumps(names)}
        event["response"]["privateChallengeParameters"] = {"answer": "reply-%d" % step}
    else:
        expected = req["privateChallengeParameters"]["answer"]
        event["response"]["answerCorrect"] = req["challengeAnswer"] == expected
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """The challengeMetadata a create auth challenge trigger sets is carried into the session that
    the next create and define invocations receive, so a two-step custom flow can name its steps.
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-xsvc-cam-role-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-xsvc-cam-fn-")
    ctx.on_cleanup(lambda: _drain_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _make_function(lam, fn, role_arn)
    ctx.on_cleanup(_guarded(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-cam-pool-"),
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
        UserPoolId=pool_id, ClientName="sim2real-cam-app",
        ExplicitAuthFlows=["ALLOW_CUSTOM_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    user = "custom-flow-user"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")

    first = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="CUSTOM_AUTH",
        AuthParameters={"USERNAME": user},
    )
    assert first.get("ChallengeName") == "CUSTOM_CHALLENGE", f"flow opened with {first!r}"
    assert first["ChallengeParameters"].get("earlier") == "[]", (
        f"the first create invocation saw prior steps {first['ChallengeParameters']!r}"
    )

    second = idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="CUSTOM_CHALLENGE",
        Session=first["Session"], ChallengeResponses={"USERNAME": user, "ANSWER": "reply-1"},
    )
    assert second.get("ChallengeName") == "CUSTOM_CHALLENGE", (
        f"a correct first answer did not lead to a second challenge: {second!r}"
    )
    assert "AuthenticationResult" not in second, "tokens were issued after only one step"
    assert second["ChallengeParameters"].get("earlier") == json.dumps(["STEP-1"]), (
        f"the second create invocation saw prior steps {second['ChallengeParameters'].get('earlier')!r}"
    )

    done = idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="CUSTOM_CHALLENGE",
        Session=second["Session"], ChallengeResponses={"USERNAME": user, "ANSWER": "reply-2"},
    )
    # define grants tokens only when the session names the steps STEP-1 then STEP-2
    result = done.get("AuthenticationResult") or {}
    assert result.get("IdToken") and result.get("AccessToken"), (
        f"the completed two-step flow issued no tokens: {sorted(done)!r}"
    )
    me = idp.get_user(AccessToken=result["AccessToken"])
    assert me["Username"] == user, f"tokens belong to {me['Username']!r}, not {user!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
