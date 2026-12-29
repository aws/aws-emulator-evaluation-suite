"""admin-user-auth-offers-choices-when-the-preferred-factor-is-unavailable."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-user-auth-offers-choices-when-the-preferred-factor-is-unavailable"
GROUP = "choice-based-sign-in"
SERVICES = ["cognito-idp"]


def _new_password() -> str:
    """A password meeting the default policy: upper, lower, digit and symbol."""
    return f"Pw9#{secrets.token_hex(12)}"


def _gone_ok(undo, *codes: str):
    """Cleanup that treats only the given not-found codes as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """USER_AUTH signs an eligible user in at once with PREFERRED_CHALLENGE PASSWORD, continues a
    temporary-password user to NEW_PASSWORD_REQUIRED, and answers an unavailable preferred factor
    with SELECT_CHALLENGE listing only the password factors, whose PASSWORD answer issues tokens.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-choice-pool-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda p=pool: idp.delete_user_pool(UserPoolId=p),
                            "ResourceNotFoundException"))
    assert pool.startswith(f"{ctx.region}_"), f"pool id {pool!r} does not start with the region"

    client = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName=ctx.unique_name("sim2real-choice-app-"),
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    settled, fresh = ctx.unique_name("sim2real-settled-"), ctx.unique_name("sim2real-fresh-")
    settled_pw, fresh_temp = _new_password(), _new_password()
    idp.admin_create_user(UserPoolId=pool, Username=settled, MessageAction="SUPPRESS",
                          TemporaryPassword=_new_password())
    idp.admin_set_user_password(UserPoolId=pool, Username=settled, Password=settled_pw,
                                Permanent=True)
    idp.admin_create_user(UserPoolId=pool, Username=fresh, MessageAction="SUPPRESS",
                          TemporaryPassword=fresh_temp)

    def begin(user: str, **params: str) -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool, ClientId=client, AuthFlow="USER_AUTH",
            AuthParameters={"USERNAME": user, **params},
        )

    direct = begin(settled, PREFERRED_CHALLENGE="PASSWORD", PASSWORD=settled_pw)
    access = (direct.get("AuthenticationResult") or {}).get("AccessToken")
    assert access and direct.get("ChallengeName") is None, (
        f"an eligible user preferring PASSWORD should get tokens with no challenge, got "
        f"ChallengeName={direct.get('ChallengeName')!r}, keys={sorted(direct)!r}"
    )
    who = idp.get_user(AccessToken=access)["Username"]
    assert who == settled, f"the issued access token resolves to {who!r}, expected {settled!r}"

    pending = begin(fresh, PREFERRED_CHALLENGE="PASSWORD", PASSWORD=fresh_temp)
    assert pending.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"a temporary-password user should continue to NEW_PASSWORD_REQUIRED, got "
        f"{pending.get('ChallengeName')!r}"
    )
    assert "AuthenticationResult" not in pending, (
        f"a user still owing a new password was issued tokens: keys={sorted(pending)!r}"
    )
    assert len(pending.get("Session") or "") >= 20, "NEW_PASSWORD_REQUIRED came without a Session"

    fallback = begin(settled, PREFERRED_CHALLENGE="WEB_AUTHN")
    assert fallback.get("ChallengeName") == "SELECT_CHALLENGE", (
        f"preferring WEB_AUTHN for a user with no passkey should fall back to SELECT_CHALLENGE, "
        f"got {fallback.get('ChallengeName')!r}"
    )
    offered = set(fallback.get("AvailableChallenges") or [])
    assert offered == {"PASSWORD", "PASSWORD_SRP"}, (
        f"a user with only a password should be offered PASSWORD and PASSWORD_SRP, got {sorted(offered)!r}"
    )
    assert "AuthenticationResult" not in fallback, "SELECT_CHALLENGE response carried tokens"

    chosen = idp.admin_respond_to_auth_challenge(
        UserPoolId=pool, ClientId=client, ChallengeName="SELECT_CHALLENGE",
        Session=fallback["Session"],
        ChallengeResponses={"USERNAME": settled, "ANSWER": "PASSWORD", "PASSWORD": settled_pw},
    )
    chosen_access = (chosen.get("AuthenticationResult") or {}).get("AccessToken")
    assert chosen_access, f"choosing PASSWORD from the offered list issued no tokens: {sorted(chosen)!r}"
    who = idp.get_user(AccessToken=chosen_access)["Username"]
    assert who == settled, f"the chosen-factor access token resolves to {who!r}, expected {settled!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
