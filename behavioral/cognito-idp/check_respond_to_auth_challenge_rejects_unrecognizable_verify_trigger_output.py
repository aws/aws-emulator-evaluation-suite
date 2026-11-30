"""respond-to-auth-challenge-rejects-unrecognizable-verify-trigger-output."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "respond-to-auth-challenge-rejects-unrecognizable-verify-trigger-output"
GROUP = "custom-auth-triggers"
SERVICES = ["cognito-idp"]

# One function serves the three custom-auth triggers; only the verify step misbehaves, and only
# for the user named in MISBEHAVE_FOR.
_SOURCE = '''
import os


def handler(event, context):
    kind = event.get("triggerSource", "")
    req, resp = event["request"], event["response"]
    if kind.startswith("DefineAuthChallenge"):
        rounds = req.get("session") or []
        resp["issueTokens"] = bool(rounds) and bool(rounds[-1].get("challengeResult"))
        resp["failAuthentication"] = bool(rounds) and not rounds[-1].get("challengeResult")
        if not rounds:
            resp["challengeName"] = "CUSTOM_CHALLENGE"
    elif kind.startswith("CreateAuthChallenge"):
        resp["publicChallengeParameters"] = {"question": "first prime above ten"}
        resp["privateChallengeParameters"] = {"solution": "11"}
        resp["challengeMetadata"] = "PRIME"
    elif kind.startswith("VerifyAuthChallengeResponse"):
        if event.get("userName") == os.environ["MISBEHAVE_FOR"]:
            return "verification skipped"
        resp["answerCorrect"] = req.get("challengeAnswer") == req["privateChallengeParameters"]["solution"]
    return event
'''


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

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


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a success: {out!r}")


def _bounded(fn, retry_code):
    """Call ``fn`` and retry only ``retry_code``, at most 10 attempts with backoff."""
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    raise AssertionError("unreachable")


def _package() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("trigger.py", _SOURCE)
    return raw.getvalue()


def _begin(idp, client_id, username):
    return idp.initiate_auth(
        ClientId=client_id, AuthFlow="CUSTOM_AUTH", AuthParameters={"USERNAME": username}
    )


def _reply(idp, client_id, username, session, answer):
    return idp.respond_to_auth_challenge(
        ClientId=client_id,
        ChallengeName="CUSTOM_CHALLENGE",
        Session=session,
        ChallengeResponses={"USERNAME": username, "ANSWER": answer},
    )


def _payload(token: str) -> dict:
    """Claims of a JWT; fails unless ``token`` is three non-empty base64url segments."""
    parts = token.split(".")
    assert len(parts) == 3 and all(parts), f"token has {len(parts)} segments, expected a JWT"
    body = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(body))


def _assert_signed_in(answer, username, who):
    """The answer carries Bearer tokens for ``username``: access and ID JWTs, a refresh token."""
    assert "AuthenticationResult" in answer, f"{who}: no tokens issued; keys {sorted(answer)!r}"
    result = answer["AuthenticationResult"]
    access, ident = _payload(result["AccessToken"]), _payload(result["IdToken"])
    assert (access["token_use"], access["username"]) == ("access", username), (
        f"{who}: access token claims {access.get('token_use')!r} {access.get('username')!r}"
    )
    assert (ident["token_use"], ident["cognito:username"]) == ("id", username), (
        f"{who}: ID token claims {ident.get('token_use')!r} {ident.get('cognito:username')!r}"
    )
    assert result["RefreshToken"], f"{who}: the refresh token was empty"
    assert (result["TokenType"], result["ExpiresIn"]) == ("Bearer", 3600), (
        f"{who}: token type and lifetime were {result['TokenType']!r} {result['ExpiresIn']!r}"
    )


def _wait_attempts(ctx) -> int:
    """Waiter attempts at a 2 s delay: a quarter of the time left, at least 5."""
    return max(5, int(_time_left(ctx) / 4 / 2))


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A VerifyAuthChallengeResponse trigger returning something other than the event makes
    RespondToAuthChallenge fail with InvalidLambdaResponseException and issue no tokens; another
    user's answer succeeds, and this user's succeeds once the trigger returns the event.
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-vtrig-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    created = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-vtrig-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = created["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-vtrig-app-"),
        ExplicitAuthFlows=["ALLOW_CUSTOM_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    misbehaving = ctx.unique_name("sim2real-vtrig-target-")
    healthy = ctx.unique_name("sim2real-vtrig-peer-")
    for who in (misbehaving, healthy):
        idp.admin_create_user(UserPoolId=pool_id, Username=who, MessageAction="SUPPRESS")
        idp.admin_set_user_password(UserPoolId=pool_id, Username=who,
                                    Password="Quartz-Meadow-8814", Permanent=True)

    function = ctx.unique_name("sim2real-vtrig-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function}"))
    function_arn = _bounded(lambda: lam.create_function(
        FunctionName=function, Runtime="python3.13", Role=role_arn,
        Handler="trigger.handler", Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
        Environment={"Variables": {"MISBEHAVE_FOR": misbehaving}},
        Tags={"sim2real": CHECK},
    )["FunctionArn"], "InvalidParameterValueException")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=function),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=function, WaiterConfig={"Delay": 2, "MaxAttempts": _wait_attempts(ctx)})
    lam.add_permission(
        FunctionName=function, StatementId="allow-user-pool", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=created["Arn"],
        SourceAccount=ctx.account,
    )
    idp.update_user_pool(UserPoolId=pool_id, LambdaConfig={
        "DefineAuthChallenge": function_arn,
        "CreateAuthChallenge": function_arn,
        "VerifyAuthChallengeResponse": function_arn,
    })

    # Positive control: the peer is challenged and its correct answer yields tokens.
    peer_start = _bounded(lambda: _begin(idp, app, healthy), "UserLambdaValidationException")
    assert peer_start.get("ChallengeParameters", {}).get("question") == "first prime above ten", (
        f"peer challenge parameters were {peer_start.get('ChallengeParameters')!r}"
    )
    peer_done = _reply(idp, app, healthy, peer_start["Session"], "11")
    _assert_signed_in(peer_done, healthy, "peer")

    # The challenge itself is issued normally; only the verification output is malformed.
    target_start = _begin(idp, app, misbehaving)
    assert target_start.get("ChallengeName") == "CUSTOM_CHALLENGE", (
        f"expected CUSTOM_CHALLENGE for the target, got {target_start.get('ChallengeName')!r}"
    )
    got = _refused(lambda: _reply(idp, app, misbehaving, target_start["Session"], "11"))
    assert got == ("InvalidLambdaResponseException", "Unrecognizable lambda output"), (
        f"expected InvalidLambdaResponseException 'Unrecognizable lambda output', got {got!r}"
    )

    # Restore: point the misbehaviour elsewhere; a fresh challenge for the target now completes.
    lam.update_function_configuration(
        FunctionName=function,
        Environment={"Variables": {"MISBEHAVE_FOR": "no-such-user"}},
    )
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=function, WaiterConfig={"Delay": 2, "MaxAttempts": _wait_attempts(ctx)})
    retry_start = _begin(idp, app, misbehaving)
    assert retry_start.get("ChallengeName") == "CUSTOM_CHALLENGE", (
        f"after the fix, expected CUSTOM_CHALLENGE, got {retry_start.get('ChallengeName')!r}"
    )
    assert retry_start.get("ChallengeParameters", {}).get("question") == "first prime above ten", (
        f"after the fix, challenge parameters were {retry_start.get('ChallengeParameters')!r}"
    )
    retry_done = _reply(idp, app, misbehaving, retry_start["Session"], "11")
    _assert_signed_in(retry_done, misbehaving, "target after the fix")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
