"""refresh-token-flow-name-reissues-tokens-in-the-same-session."""
from __future__ import annotations

import base64
import json
import re
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refresh-token-flow-name-reissues-tokens-in-the-same-session"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

APP_FLOWS = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
POOL_ID_FORM = re.compile(r"[\w-]+_[0-9a-zA-Z]+")
CLIENT_ID_FORM = re.compile(r"[\w+]{1,128}")


def _gone_ok(undo, *absent_codes: str):
    """A teardown that treats only the named not-found codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return run_undo


def _payload(jwt: str) -> dict:
    """The decoded claims segment of a compact JWT."""
    parts = jwt.split(".")
    assert len(parts) == 3, f"a token had {len(parts)} dot-separated segments, not 3"
    body = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(body))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """InitiateAuth with the REFRESH_TOKEN flow name trades a refresh token for new ID and access
    tokens of the same user and sign-in session, as REFRESH_TOKEN_AUTH does, without a new refresh token.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_InitiateAuth.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-rtalias-pool-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException"))
    assert POOL_ID_FORM.fullmatch(pool_id), f"pool id has an unexpected form: {pool_id!r}"

    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-rtalias-app-"),
        ExplicitAuthFlows=APP_FLOWS, GenerateSecret=False,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda p=pool_id, a=app: idp.delete_user_pool_client(UserPoolId=p, ClientId=a),
        "ResourceNotFoundException",
    ))
    assert CLIENT_ID_FORM.fullmatch(app), f"client id has an unexpected form: {app!r}"

    member = ctx.unique_name("sim2real-rtalias-user-")
    secret = f"Rt{secrets.token_hex(10)}#Q7"
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    ctx.on_cleanup(_gone_ok(
        lambda p=pool_id, u=member: idp.admin_delete_user(UserPoolId=p, Username=u),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=member, Password=secret, Permanent=True)

    first = idp.initiate_auth(
        ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": secret},
    )["AuthenticationResult"]
    refresh = first["RefreshToken"]
    assert isinstance(refresh, str) and len(refresh) > 20, "password sign-in returned no usable refresh token"
    origin = _payload(first["AccessToken"])

    renewed = idp.initiate_auth(
        ClientId=app, AuthFlow="REFRESH_TOKEN", AuthParameters={"REFRESH_TOKEN": refresh},
    )
    assert "ChallengeName" not in renewed, f"the refresh answered a challenge: {renewed.get('ChallengeName')!r}"
    tokens = renewed["AuthenticationResult"]
    assert {"AccessToken", "IdToken"} <= set(tokens), f"the refresh returned only {sorted(tokens)!r}"
    assert "RefreshToken" not in tokens, "the refresh issued a new refresh token on a client without rotation"
    assert tokens["AccessToken"] != first["AccessToken"], "the refresh handed back the original access token"

    access = _payload(tokens["AccessToken"])
    assert access["token_use"] == "access", f"the new access token has token_use {access['token_use']!r}"
    assert access["client_id"] == app, "the new access token names another app client"
    assert access["sub"] == origin["sub"], "the new access token names another user"
    assert access["origin_jti"] == origin["origin_jti"], (
        "the new access token belongs to another sign-in session than the refreshed one"
    )
    assert access["jti"] != origin["jti"], "the new access token reuses the original token id"
    ident = _payload(tokens["IdToken"])
    assert ident["cognito:username"] == member and ident["aud"] == app, (
        f"the new ID token names user/audience {ident['cognito:username']!r}/{ident['aud']!r}"
    )

    me = idp.get_user(AccessToken=tokens["AccessToken"])["Username"]
    assert me == member, f"GetUser with the refreshed access token answered for {me!r}"

    legacy = idp.initiate_auth(
        ClientId=app, AuthFlow="REFRESH_TOKEN_AUTH", AuthParameters={"REFRESH_TOKEN": refresh},
    )["AuthenticationResult"]
    legacy_access = _payload(legacy["AccessToken"])
    assert legacy_access["origin_jti"] == origin["origin_jti"], (
        "REFRESH_TOKEN_AUTH with the same refresh token issued a token of another session"
    )
    assert "RefreshToken" not in legacy, "REFRESH_TOKEN_AUTH issued a new refresh token"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
