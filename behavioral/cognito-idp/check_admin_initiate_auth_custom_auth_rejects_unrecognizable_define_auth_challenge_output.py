"""admin-initiate-auth-custom-auth-rejects-unrecognizable-define-auth-challenge-output."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-initiate-auth-custom-auth-rejects-unrecognizable-define-auth-challenge-output"
GROUP = "custom-auth-triggers"
SERVICES = ["cognito-idp"]

_HANDLER = '''
import os


def handler(event, context):
    source = event.get("triggerSource")
    if source == "DefineAuthChallenge_Authentication":
        if event.get("userName") == os.environ["BROKEN_FOR"]:
            return "plain text instead of the trigger event"
        history = event["request"].get("session") or []
        if not history:
            event["response"]["challengeName"] = "CUSTOM_CHALLENGE"
            event["response"]["issueTokens"] = False
            event["response"]["failAuthentication"] = False
        elif history[-1].get("challengeResult"):
            event["response"]["issueTokens"] = True
            event["response"]["failAuthentication"] = False
        else:
            event["response"]["issueTokens"] = False
            event["response"]["failAuthentication"] = True
    elif source == "CreateAuthChallenge_Authentication":
        event["response"]["publicChallengeParameters"] = {"hint": "colour of the sky"}
        event["response"]["privateChallengeParameters"] = {"expected": os.environ["SECRET_WORD"]}
        event["response"]["challengeMetadata"] = "WORD"
    elif source == "VerifyAuthChallengeResponse_Authentication":
        wanted = event["request"]["privateChallengeParameters"]["expected"]
        event["response"]["answerCorrect"] = event["request"].get("challengeAnswer") == wanted
    return event
'''

_SECRET_WORD = "cerulean"
_PASSWORD = "Tidepool-Marker-42"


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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(lam, name, role_arn, broken_for):
    """Create the trigger function, retrying only while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": _zip_source()},
                Timeout=10,
                MemorySize=128,
                Environment={"Variables": {"BROKEN_FOR": broken_for, "SECRET_WORD": _SECRET_WORD}},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _new_user(idp, pool_id, username):
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True
    )


def _start_custom(idp, pool_id, client_id, username):
    return idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="CUSTOM_AUTH",
        AuthParameters={"USERNAME": username},
    )


def _start_custom_when_invocable(idp, pool_id, client_id, username):
    """First CUSTOM_AUTH start, retrying only while the new invoke permission and the pool's new
    trigger configuration propagate."""
    delay = 2.0
    for attempt in range(10):
        try:
            return _start_custom(idp, pool_id, client_id, username)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "UserLambdaValidationException" or (
                err["Code"] == "InvalidParameterException"
                and "trigger is not configured" in err.get("Message", "")
            )
            if not propagating or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _jwt_claims(token: str) -> dict:
    """Claims of a JWT; fails unless ``token`` is three non-empty base64url segments."""
    segments = token.split(".")
    assert len(segments) == 3 and all(segments), (
        f"token has {len(segments)} segments, expected a JWT"
    )
    body = segments[1] + "=" * (-len(segments[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(body))


def _assert_tokens(response, username, label):
    """``response`` signed ``username`` in: Bearer access and ID JWTs naming it, a refresh token."""
    assert "AuthenticationResult" in response, (
        f"{label}: no tokens issued; response keys {sorted(response)!r}"
    )
    result = response["AuthenticationResult"]
    access = _jwt_claims(result["AccessToken"])
    identity = _jwt_claims(result["IdToken"])
    assert (access["token_use"], access["username"]) == ("access", username), (
        f"{label}: access token claims {access.get('token_use')!r} {access.get('username')!r}"
    )
    assert (identity["token_use"], identity["cognito:username"]) == ("id", username), (
        f"{label}: ID token claims {identity.get('token_use')!r} "
        f"{identity.get('cognito:username')!r}"
    )
    assert result["RefreshToken"], f"{label}: the refresh token was empty"
    assert (result["TokenType"], result["ExpiresIn"]) == ("Bearer", 3600), (
        f"{label}: token type and lifetime were {result['TokenType']!r} {result['ExpiresIn']!r}"
    )


def _wait_attempts(ctx) -> int:
    """Waiter attempts at a 2 s delay: a quarter of the time left, at least 5."""
    return max(5, int(_time_left(ctx) / 4 / 2))


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A DefineAuthChallenge trigger that returns something other than the event makes CUSTOM_AUTH
    AdminInitiateAuth fail with InvalidLambdaResponseException, issuing no challenge; the same
    flow works for another user, and for this one once the trigger returns the event again.
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-cauth-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    pool_name = ctx.unique_name("sim2real-cauth-pool-")
    pool = idp.create_user_pool(
        PoolName=pool_name,
        Policies={"PasswordPolicy": {"MinimumLength": 8, "RequireUppercase": False,
                                     "RequireLowercase": False, "RequireNumbers": False,
                                     "RequireSymbols": False}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-cauth-app-"),
        ExplicitAuthFlows=["ALLOW_CUSTOM_AUTH", "ALLOW_ADMIN_USER_PASSWORD_AUTH",
                           "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    refused_user = ctx.unique_name("sim2real-cauth-refused-")
    control_user = ctx.unique_name("sim2real-cauth-control-")
    _new_user(idp, pool_id, refused_user)
    _new_user(idp, pool_id, control_user)

    fn_name = ctx.unique_name("sim2real-cauth-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _create_function(lam, fn_name, role_arn, refused_user)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": _wait_attempts(ctx)}
    )
    lam.add_permission(
        FunctionName=fn_name,
        StatementId="cognito-trigger",
        Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com",
        SourceArn=pool_arn,
        SourceAccount=ctx.account,
    )
    idp.update_user_pool(
        UserPoolId=pool_id,
        Policies={"PasswordPolicy": {"MinimumLength": 8, "RequireUppercase": False,
                                     "RequireLowercase": False, "RequireNumbers": False,
                                     "RequireSymbols": False}},
        LambdaConfig={
            "DefineAuthChallenge": fn_arn,
            "CreateAuthChallenge": fn_arn,
            "VerifyAuthChallengeResponse": fn_arn,
        },
    )

    # Positive control: the same trigger drives a full custom challenge for another user.
    started = _start_custom_when_invocable(idp, pool_id, client_id, control_user)
    assert started.get("ChallengeName") == "CUSTOM_CHALLENGE", (
        f"control user: expected a CUSTOM_CHALLENGE, got {started.get('ChallengeName')!r}"
    )
    assert started.get("ChallengeParameters", {}).get("hint") == "colour of the sky", (
        f"control user: public challenge parameters were {started.get('ChallengeParameters')!r}"
    )
    finished = idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id,
        ClientId=client_id,
        ChallengeName="CUSTOM_CHALLENGE",
        Session=started["Session"],
        ChallengeResponses={"USERNAME": control_user, "ANSWER": _SECRET_WORD},
    )
    _assert_tokens(finished, control_user, "control user")

    # The broken output, for the refused user only.
    code, message = _refusal(lambda: _start_custom(idp, pool_id, client_id, refused_user))
    assert (code, message) == ("InvalidLambdaResponseException", "Unrecognizable lambda output"), (
        f"expected InvalidLambdaResponseException 'Unrecognizable lambda output', "
        f"got {code!r} {message!r}"
    )

    # The refusal left the user untouched: still CONFIRMED and able to sign in with a password.
    status = idp.admin_get_user(UserPoolId=pool_id, Username=refused_user)["UserStatus"]
    assert status == "CONFIRMED", f"refused user's status became {status!r}, expected CONFIRMED"
    by_password = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": refused_user, "PASSWORD": _PASSWORD},
    )
    _assert_tokens(by_password, refused_user, "password sign-in of the refused user")

    # Restore: the trigger returns the event for everyone, and the identical call now succeeds.
    lam.update_function_configuration(
        FunctionName=fn_name,
        Environment={"Variables": {"BROKEN_FOR": control_user + "-nobody",
                                   "SECRET_WORD": _SECRET_WORD}},
    )
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": _wait_attempts(ctx)}
    )
    restored = _start_custom(idp, pool_id, client_id, refused_user)
    assert restored.get("ChallengeName") == "CUSTOM_CHALLENGE", (
        f"after the trigger was fixed, expected CUSTOM_CHALLENGE, got "
        f"{restored.get('ChallengeName')!r}"
    )
    assert restored.get("Session"), "after the trigger was fixed, the challenge carried no Session"
    assert restored.get("ChallengeParameters", {}).get("hint") == "colour of the sky", (
        f"after the trigger was fixed, public challenge parameters were "
        f"{restored.get('ChallengeParameters')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
