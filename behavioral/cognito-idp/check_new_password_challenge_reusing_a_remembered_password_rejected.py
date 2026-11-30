"""new-password-challenge-reusing-a-remembered-password-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-password-challenge-reusing-a-remembered-password-rejected"
GROUP = "password-history"
SERVICES = ["cognito-idp"]

_EARLIER = "Ledger-Harbor7!q"
_TEMPORARY = "Interim-Cobalt3?z"
_REPLACEMENT = "Orchard-Signal9#k"


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _gone(idp, pool_id):
    def undo():
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _pool_with_forced_change(ctx, idp, label, policy):
    """A pool whose one user remembers _EARLIER and now must replace _TEMPORARY."""
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name(f"sim2real-pwhist-{label}-"),
        UserPoolTier="ESSENTIALS",
        Policies={"PasswordPolicy": policy},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone(idp, pool_id))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="ledger-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = "harbor-clerk"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_EARLIER, Permanent=True)
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_TEMPORARY, Permanent=False)
    started = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _TEMPORARY},
    )
    assert started.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"{label}: sign-in with the temporary password gave challenge {started.get('ChallengeName')!r}"
    )
    return pool_id, client_id, user, started["Session"]


def _answer(idp, pool_id, client_id, user, session, password):
    return idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="NEW_PASSWORD_REQUIRED",
        Session=session, ChallengeResponses={"USERNAME": user, "NEW_PASSWORD": password},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With password history on, a NEW_PASSWORD_REQUIRED answer naming a remembered password is
    refused and the user stays in FORCE_CHANGE_PASSWORD; the same session then accepts a new one.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/feature-plans-features-essentials.html
    """
    idp = ctx.client("cognito-idp")
    base = {"MinimumLength": 8, "RequireUppercase": True, "RequireLowercase": True,
            "RequireNumbers": True, "RequireSymbols": True}

    # Control: the same answer in a pool that keeps no history is accepted.
    t_pool, t_client, t_user, t_session = _pool_with_forced_change(ctx, idp, "open", base)
    accepted = _answer(idp, t_pool, t_client, t_user, t_session, _EARLIER)
    assert "AccessToken" in accepted.get("AuthenticationResult", {}), (
        f"a pool without history did not issue tokens for the earlier password: {sorted(accepted)!r}"
    )

    h_pool, h_client, h_user, h_session = _pool_with_forced_change(
        ctx, idp, "hist", {**base, "PasswordHistorySize": 3}
    )
    stored = idp.describe_user_pool(UserPoolId=h_pool)["UserPool"]["Policies"]["PasswordPolicy"]
    assert stored.get("PasswordHistorySize") == 3, f"history size read back as {stored!r}"

    got = _refusal(lambda: _answer(idp, h_pool, h_client, h_user, h_session, _EARLIER))
    assert got == ("PasswordHistoryPolicyViolationException", "Password has previously been used"), (
        f"answering with a remembered password gave {got!r}"
    )
    status = idp.admin_get_user(UserPoolId=h_pool, Username=h_user)["UserStatus"]
    assert status == "FORCE_CHANGE_PASSWORD", f"after the refusal the user status is {status!r}"

    # The refusal leaves the session usable: a password outside the history completes it.
    done = _answer(idp, h_pool, h_client, h_user, h_session, _REPLACEMENT)
    assert "AccessToken" in done.get("AuthenticationResult", {}), (
        f"a fresh password on the same session did not issue tokens: {sorted(done)!r}"
    )
    status = idp.admin_get_user(UserPoolId=h_pool, Username=h_user)["UserStatus"]
    assert status == "CONFIRMED", f"after the accepted change the user status is {status!r}"
    again = idp.admin_initiate_auth(
        UserPoolId=h_pool, ClientId=h_client, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": h_user, "PASSWORD": _REPLACEMENT},
    )
    assert "AccessToken" in again.get("AuthenticationResult", {}), (
        f"signing in with the replacement password gave {sorted(again)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
