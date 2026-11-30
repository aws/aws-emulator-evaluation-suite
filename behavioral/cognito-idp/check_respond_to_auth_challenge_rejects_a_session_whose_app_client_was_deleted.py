"""respond-to-auth-challenge-rejects-a-session-whose-app-client-was-deleted."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "respond-to-auth-challenge-rejects-a-session-whose-app-client-was-deleted"
GROUP = "auth-challenge-sessions"
SERVICES = ["cognito-idp"]

_TEMPORARY = "Interim-Gravel-7731"
_CHOSEN = "Settled-Harbor-5592"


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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _app_client(ctx, idp, pool_id):
    return idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-rac-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]


def _start(idp, client_id, username, password):
    return idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )


def _answer(idp, client_id, session, username):
    return idp.respond_to_auth_challenge(
        ClientId=client_id,
        ChallengeName="NEW_PASSWORD_REQUIRED",
        Session=session,
        ChallengeResponses={"USERNAME": username, "NEW_PASSWORD": _CHOSEN},
    )


def _await_client_gone(idp, pool_id, client_id, budget_s):
    """Poll DescribeUserPoolClient until the deleted client reads as not found."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted app client still readable after {budget_s:.0f}s")
        time.sleep(1.0)


def _decoded(token: str) -> dict:
    """Claims of a JWT; fails unless ``token`` is three non-empty base64url segments."""
    pieces = token.split(".")
    assert len(pieces) == 3 and all(pieces), f"token has {len(pieces)} segments, expected a JWT"
    body = pieces[1] + "=" * (-len(pieces[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(body))


def _assert_issued(answer, username, client_id, who):
    """``answer`` signed ``username`` in through ``client_id``: Bearer JWTs and a refresh token."""
    assert "AuthenticationResult" in answer, f"{who}: no tokens issued; keys {sorted(answer)!r}"
    result = answer["AuthenticationResult"]
    access = _decoded(result["AccessToken"])
    assert (access["token_use"], access["username"], access["client_id"]) == (
        "access", username, client_id), (
        f"{who}: access token claims {access.get('token_use')!r} {access.get('username')!r} "
        f"{access.get('client_id')!r}"
    )
    identity = _decoded(result["IdToken"])
    assert (identity["token_use"], identity["aud"]) == ("id", client_id), (
        f"{who}: ID token claims {identity.get('token_use')!r} {identity.get('aud')!r}"
    )
    assert result["RefreshToken"], f"{who}: the refresh token was empty"
    assert (result["TokenType"], result["ExpiresIn"]) == ("Bearer", 3600), (
        f"{who}: token type and lifetime were {result['TokenType']!r} {result['ExpiresIn']!r}"
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Answering a NEW_PASSWORD_REQUIRED challenge through an app client deleted after the
    challenge was issued fails with ResourceNotFoundException and leaves the password unchanged;
    the user can still complete the same challenge through a live client.
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-rac-pool-"),
        Policies={"PasswordPolicy": {"MinimumLength": 8, "RequireUppercase": False,
                                     "RequireLowercase": False, "RequireNumbers": False,
                                     "RequireSymbols": False}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    doomed_client = _app_client(ctx, idp, pool_id)
    live_client = _app_client(ctx, idp, pool_id)

    stranded = ctx.unique_name("sim2real-rac-stranded-")
    control = ctx.unique_name("sim2real-rac-control-")
    for name in (stranded, control):
        idp.admin_create_user(UserPoolId=pool_id, Username=name, TemporaryPassword=_TEMPORARY,
                              MessageAction="SUPPRESS")

    pending = _start(idp, doomed_client, stranded, _TEMPORARY)
    assert pending.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"expected NEW_PASSWORD_REQUIRED on the first client, got {pending.get('ChallengeName')!r}"
    )

    # Positive control: the same challenge, answered through a live client, completes.
    issued = _start(idp, live_client, control, _TEMPORARY)
    assert issued.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"control: expected NEW_PASSWORD_REQUIRED, got {issued.get('ChallengeName')!r}"
    )
    done = _answer(idp, live_client, issued["Session"], control)
    _assert_issued(done, control, live_client, "control")
    control_status = idp.admin_get_user(UserPoolId=pool_id, Username=control)["UserStatus"]
    assert control_status == "CONFIRMED", (
        f"control: status after the new password was {control_status!r}, expected CONFIRMED"
    )

    idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=doomed_client)
    _await_client_gone(idp, pool_id, doomed_client, max(10.0, min(60.0, _time_left(ctx) / 4)))

    code, message = _refusal(lambda: _answer(idp, doomed_client, pending["Session"], stranded))
    expected = ("ResourceNotFoundException", "Username/client id combination not found.")
    assert (code, message) == expected, f"expected {expected!r}, got {(code, message)!r}"

    # The refused answer changed nothing: the user still owes a new password.
    status = idp.admin_get_user(UserPoolId=pool_id, Username=stranded)["UserStatus"]
    assert status == "FORCE_CHANGE_PASSWORD", (
        f"after the refused answer the status was {status!r}, expected FORCE_CHANGE_PASSWORD"
    )
    code, message = _refusal(lambda: _start(idp, live_client, stranded, _CHOSEN))
    assert (code, message) == ("NotAuthorizedException", "Incorrect username or password."), (
        f"signing in with the refused new password gave {code!r} {message!r}"
    )

    # Through the live client the same user is challenged again and completes it.
    again = _start(idp, live_client, stranded, _TEMPORARY)
    assert again.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"expected the challenge to be issued again, got {again.get('ChallengeName')!r}"
    )
    completed = _answer(idp, live_client, again["Session"], stranded)
    _assert_issued(completed, stranded, live_client, "stranded user via the live client")
    final = idp.admin_get_user(UserPoolId=pool_id, Username=stranded)["UserStatus"]
    assert final == "CONFIRMED", f"final status was {final!r}, expected CONFIRMED"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
