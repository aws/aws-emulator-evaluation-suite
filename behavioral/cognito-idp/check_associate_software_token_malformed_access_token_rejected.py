"""associate-software-token-malformed-access-token-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-software-token-malformed-access-token-rejected"
GROUP = "mfa"
SERVICES = ["cognito-idp"]


def _refusal(call):
    """The (code, message) ``call`` is refused with; an accepted call raises."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted; response keys {sorted(out)!r}")


def _drop_pool(idp, pool_id):
    def undo():
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """AssociateSoftwareToken refuses an access token holding a character outside its token
    alphabet before authenticating it, while a well-formed forged token fails authentication
    and the user's own token still yields a TOTP secret.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-totp-assoc"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )
    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="totp-enrolment-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    member = "mary-major"
    secret_word = f"Pw-{ctx.unique_name('k')[-12:]}-Zq9!"
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=member, Password=secret_word, Permanent=True
    )
    signed_in = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=app_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": secret_word},
    )["AuthenticationResult"]
    access = signed_in["AccessToken"]

    # '~' sits outside the token alphabet, so the request fails validation, not authentication.
    got = _refusal(lambda: idp.associate_software_token(AccessToken=access + "~"))
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'accessToken' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [A-Za-z0-9-_=.]+",
    ), f"a token with '~' appended was refused with {got!r}"

    forged = _refusal(lambda: idp.associate_software_token(AccessToken="forged.token.value"))
    assert forged == ("NotAuthorizedException", "Invalid Access Token"), (
        f"a well-formed but forged token was refused with {forged!r}"
    )

    before = idp.admin_get_user(UserPoolId=pool_id, Username=member)
    assert "UserMFASettingList" not in before and "PreferredMfaSetting" not in before, (
        f"the refused calls left MFA state on the user: "
        f"{before.get('UserMFASettingList')!r} {before.get('PreferredMfaSetting')!r}"
    )

    secret = idp.associate_software_token(AccessToken=access)["SecretCode"]
    assert re.fullmatch(r"[A-Z2-7]{16,}", secret), (
        f"the TOTP secret is {len(secret)} characters and not base32"
    )
    me = idp.get_user(AccessToken=access)
    assert me["Username"] == member, (
        f"the token that was refused with '~' appended belongs to {me['Username']!r}, "
        f"expected {member!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
