"""the-id-and-access-tokens-of-one-sign-in-share-an-event-id."""
from __future__ import annotations

import base64
import json

from behavioral_harness import tags

CHECK = "the-id-and-access-tokens-of-one-sign-in-share-an-event-id"
GROUP = "token-claims"
SERVICES = ["cognito-idp"]

PASSWORD = "Sup3r-Secret-Passw0rd!"


def _claims(token: str) -> dict:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """The ID and access tokens of one sign-in carry the same event_id claim, and a second
    sign-in gets a different event_id."""
    cog = ctx.client("cognito-idp")
    pool_id = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cip-claims-"),
        UserPoolTags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda _p=pool_id: cog.delete_user_pool(UserPoolId=_p))
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-behav-cip-client-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(lambda _p=pool_id, _c=client_id: cog.delete_user_pool_client(UserPoolId=_p, ClientId=_c))
    username = ctx.unique_name("sim2real-behav-cip-user-")
    cog.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(lambda _p=pool_id, _u=username: cog.admin_delete_user(UserPoolId=_p, Username=_u))
    cog.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=PASSWORD, Permanent=True)

    def sign_in() -> tuple[dict, dict]:
        result = cog.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": PASSWORD},
        )["AuthenticationResult"]
        return _claims(result["IdToken"]), _claims(result["AccessToken"])

    id_claims, access_claims = sign_in()
    assert id_claims.get("token_use") == "id" and access_claims.get("token_use") == "access", (
        f"token_use claims were {id_claims.get('token_use')!r} / {access_claims.get('token_use')!r}"
    )
    assert "event_id" in id_claims, f"the ID token has no event_id claim: {sorted(id_claims)!r}"
    assert "event_id" in access_claims, f"the access token has no event_id claim: {sorted(access_claims)!r}"
    assert id_claims["event_id"] == access_claims["event_id"], (
        f"one sign-in's tokens name different events: {id_claims['event_id']!r} vs {access_claims['event_id']!r}"
    )
    second_id, _ = sign_in()
    assert second_id.get("event_id") != id_claims["event_id"], (
        f"two sign-ins share event_id {id_claims['event_id']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
