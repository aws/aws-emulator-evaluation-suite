"""user-auth-software-token-mfa-as-preferred-first-factor-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-auth-software-token-mfa-as-preferred-first-factor-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]


def _undo(action, *gone: str):
    """Cleanup that runs ``action`` and raises unless the error says the resource is already gone."""

    def _run() -> None:
        try:
            action()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return _run


def _refusal(call) -> tuple:
    """``(code, message)`` of a refused call; an accepted call fails the check with its answer."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """USER_AUTH naming SOFTWARE_TOKEN_MFA as its preferred challenge is refused, as TOTP is never a
    first factor, while the neighbouring PASSWORD preference on the same client issues tokens.
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-totp-first-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda p=pool: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException"))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )

    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName=ctx.unique_name("sim2real-totp-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _undo(
            lambda p=pool, c=app: idp.delete_user_pool_client(UserPoolId=p, ClientId=c),
            "ResourceNotFoundException",
        )
    )

    holder = ctx.unique_name("sim2real-totp-user-")
    secret = f"Pw6$-{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool, Username=holder, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _undo(
            lambda p=pool, u=holder: idp.admin_delete_user(UserPoolId=p, Username=u),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(UserPoolId=pool, Username=holder, Password=secret, Permanent=True)

    def prefer(challenge: str) -> dict:
        return idp.initiate_auth(
            ClientId=app,
            AuthFlow="USER_AUTH",
            AuthParameters={"USERNAME": holder, "PREFERRED_CHALLENGE": challenge, "PASSWORD": secret},
        )

    got = _refusal(lambda: prefer("SOFTWARE_TOKEN_MFA"))
    supported = "PASSWORD, PASSWORD_SRP, SMS_OTP, EMAIL_OTP, WEB_AUTHN"
    expected = (
        "InvalidParameterException",
        f"The preferred challenge must be one of the supported challenges. [{supported}]",
    )
    assert got == expected, f"PREFERRED_CHALLENGE SOFTWARE_TOKEN_MFA answered {got!r}, expected {expected!r}"

    factors = idp.admin_get_user(UserPoolId=pool, Username=holder)
    assert factors["UserStatus"] == "CONFIRMED", f"the refused sign-in left status {factors['UserStatus']!r}"
    assert not factors.get("UserMFASettingList"), (
        f"the refused sign-in enrolled MFA settings {factors.get('UserMFASettingList')!r}"
    )

    ok = prefer("PASSWORD")
    assert "ChallengeName" not in ok, f"the PASSWORD preference answered challenge {ok.get('ChallengeName')!r}"
    who = idp.get_user(AccessToken=ok["AuthenticationResult"]["AccessToken"])["Username"]
    assert who == holder, f"the PASSWORD preference token resolved to {who!r}, expected the signed-in user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
