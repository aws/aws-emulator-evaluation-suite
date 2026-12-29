"""admin-no-srp-auth-legacy-flow-issues-tokens-on-an-admin-password-client."""
from __future__ import annotations

import base64
import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-no-srp-auth-legacy-flow-issues-tokens-on-an-admin-password-client"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

PASSPHRASE = "Legacy-Flow-Pass-42!"
FLOWS = ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


def _undo(action, *gone_codes: str):
    """Cleanup that runs ``action`` and re-raises every refusal but the resource's not-found codes."""

    def _go() -> None:
        try:
            action()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _claims(jwt: str) -> dict:
    """The decoded payload segment of a compact JWT."""
    parts = jwt.split(".")
    assert len(parts) == 3, f"a token should have three dot-separated segments, got {len(parts)}"
    body = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(body))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """AdminInitiateAuth with the legacy ADMIN_NO_SRP_AUTH flow name signs a confirmed user in on a
    client that allows ALLOW_ADMIN_USER_PASSWORD_AUTH, issuing tokens for that same user.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminInitiateAuth.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-legacy-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id) and len(pool_id) <= 55, (
        f"the user pool id should be the Region, an underscore and an alphanumeric suffix; got {len(pool_id)} chars"
    )

    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-legacy-app-"),
        ExplicitAuthFlows=FLOWS,
        GenerateSecret=False,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_undo(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app_id),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[\w+]+", app_id) and len(app_id) <= 128, (
        f"the app client id should be word characters within 128; got {len(app_id)} chars"
    )

    person = ctx.unique_name("signer-")
    idp.admin_create_user(UserPoolId=pool_id, Username=person, MessageAction="SUPPRESS")
    ctx.on_cleanup(_undo(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=person),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=person, Password=PASSPHRASE, Permanent=True)
    creds = {"USERNAME": person, "PASSWORD": PASSPHRASE}

    legacy = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=app_id, AuthFlow="ADMIN_NO_SRP_AUTH", AuthParameters=creds,
    )
    assert "ChallengeName" not in legacy, (
        f"a confirmed user with no MFA was challenged: {legacy.get('ChallengeName')!r}"
    )
    issued = legacy.get("AuthenticationResult") or {}
    missing = {"AccessToken", "IdToken", "RefreshToken"} - set(issued)
    assert not missing, f"the legacy flow omitted tokens {sorted(missing)!r}; got keys {sorted(issued)!r}"
    assert issued.get("TokenType") == "Bearer", f"TokenType was {issued.get('TokenType')!r}"

    who = idp.get_user(AccessToken=issued["AccessToken"])["Username"]
    assert who == person, f"the legacy-flow access token resolves to {who!r}, expected {person!r}"

    id_claims = _claims(issued["IdToken"])
    assert (id_claims.get("token_use"), id_claims.get("aud"), id_claims.get("cognito:username")) == (
        "id", app_id, person,
    ), (
        "the legacy-flow ID token carries token_use/aud/username "
        f"{(id_claims.get('token_use'), id_claims.get('aud') == app_id, id_claims.get('cognito:username'))!r}"
    )
    access_claims = _claims(issued["AccessToken"])
    assert (access_claims.get("token_use"), access_claims.get("client_id")) == ("access", app_id), (
        f"the access token carries token_use {access_claims.get('token_use')!r}, "
        f"client_id matching the app: {access_claims.get('client_id') == app_id!r}"
    )

    current = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=app_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH", AuthParameters=creds,
    )["AuthenticationResult"]
    current_sub = _claims(current["IdToken"]).get("sub")
    assert current_sub and current_sub == id_claims.get("sub"), (
        "ADMIN_USER_PASSWORD_AUTH and ADMIN_NO_SRP_AUTH should sign in the same user: "
        f"sub present {bool(current_sub)!r}, equal {current_sub == id_claims.get('sub')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
