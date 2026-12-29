"""admin-password-auth-does-not-serve-preferred-email-otp."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-password-auth-does-not-serve-preferred-email-otp"
GROUP = "choice-based-sign-in"
SERVICES = ["cognito-idp"]

_SECRET = "Qr8$vNe2!kTz6wBu"
_MAILBOX = "success@simulator.amazonses.com"
_MISSING_PASSWORD = ("InvalidParameterException", "Missing required parameter PASSWORD")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded with keys {sorted(got)!r}")


def _shape(resp: dict) -> tuple:
    """The parts of a sign-in answer that tell a token grant from a challenge."""
    return (
        resp.get("ChallengeName"),
        resp.get("AvailableChallenges"),
        resp.get("ChallengeParameters"),
        sorted(resp.get("AuthenticationResult") or {}),
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Email OTP sign-in is offered only by USER_AUTH: for a user USER_AUTH offers EMAIL_OTP to,
    ADMIN_USER_PASSWORD_AUTH naming PREFERRED_CHALLENGE EMAIL_OTP answers exactly as the same request
    without it, refused for a missing PASSWORD and granting tokens with no OTP step given one.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-authentication-flow-methods.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pwotp-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "EMAIL_OTP"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-pwotp-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_USER_AUTH",
                           "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda p=pool_id, c=client_id: idp.delete_user_pool_client(UserPoolId=p, ClientId=c),
        "ResourceNotFoundException"))

    user = ctx.unique_name("sim2real-pwotp-user-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _MAILBOX},
                        {"Name": "email_verified", "Value": "true"}],
    )
    ctx.on_cleanup(_teardown(lambda p=pool_id, u=user: idp.admin_delete_user(UserPoolId=p, Username=u),
                             "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_SECRET, Permanent=True)

    def sign_in(flow: str, params: dict):
        return idp.admin_initiate_auth(UserPoolId=pool_id, ClientId=client_id, AuthFlow=flow,
                                       AuthParameters=params)

    offer = sign_in("USER_AUTH", {"USERNAME": user})
    assert offer.get("ChallengeName") == "SELECT_CHALLENGE", (
        f"USER_AUTH answered {offer.get('ChallengeName')!r}, expected SELECT_CHALLENGE"
    )
    assert "EMAIL_OTP" in offer.get("AvailableChallenges", []), (
        f"USER_AUTH offered {offer.get('AvailableChallenges')!r} to a user with a verified email; "
        "EMAIL_OTP is missing"
    )

    plain_refused = _refusal(lambda: sign_in("ADMIN_USER_PASSWORD_AUTH", {"USERNAME": user}))
    assert plain_refused == _MISSING_PASSWORD, (
        f"ADMIN_USER_PASSWORD_AUTH without a password gave {plain_refused!r}, "
        f"expected {_MISSING_PASSWORD!r}"
    )
    otp_refused = _refusal(lambda: sign_in(
        "ADMIN_USER_PASSWORD_AUTH", {"USERNAME": user, "PREFERRED_CHALLENGE": "EMAIL_OTP"}))
    assert otp_refused == plain_refused, (
        f"asking for EMAIL_OTP without a password gave {otp_refused!r}; "
        f"the same request without PREFERRED_CHALLENGE gave {plain_refused!r}"
    )

    plain = sign_in("ADMIN_USER_PASSWORD_AUTH", {"USERNAME": user, "PASSWORD": _SECRET})
    asked = sign_in("ADMIN_USER_PASSWORD_AUTH",
                    {"USERNAME": user, "PASSWORD": _SECRET, "PREFERRED_CHALLENGE": "EMAIL_OTP"})
    assert _shape(plain)[:2] == (None, None) and _shape(plain)[3], (
        f"the password sign-in answered challenge {plain.get('ChallengeName')!r} "
        f"(offered {plain.get('AvailableChallenges')!r}), expected tokens"
    )
    assert _shape(asked) == _shape(plain), (
        f"with PREFERRED_CHALLENGE EMAIL_OTP the password sign-in answered {_shape(asked)!r}; "
        f"without it {_shape(plain)!r}"
    )
    for label, resp in (("without PREFERRED_CHALLENGE", plain), ("with EMAIL_OTP preferred", asked)):
        who = idp.get_user(AccessToken=resp["AuthenticationResult"]["AccessToken"])["Username"]
        assert who == user, f"the password sign-in {label} issued a token for {who!r}, expected {user!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
