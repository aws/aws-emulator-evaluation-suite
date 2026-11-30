"""set-user-settings-refused-while-user-password-reset-required."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-user-settings-refused-while-user-password-reset-required"
GROUP = "user-settings"
SERVICES = ["cognito-idp"]

_SMS = [{"DeliveryMedium": "SMS", "AttributeName": "phone_number"}]
_RESET_MSG = "Password reset required for the user"


def _refusal(fn):
    """(code, message) of the ClientError fn raises; a call that succeeds fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _drop(undo, *gone: str):
    """Cleanup that runs undo() and raises unless the error is one of the not-found codes."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _go


def _admin_mfa(idp, pool_id, user):
    return idp.admin_get_user(UserPoolId=pool_id, Username=user).get("MFAOptions", [])


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An access token issued before an admin password reset cannot change MFA settings while the
    user is RESET_REQUIRED, and the same token works again once a permanent password is set.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_SetUserSettings.html
    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminResetUserPassword.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-rstreq-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException"))
    # Per-user MFA delivery preferences are accepted only while pool MFA is OPTIONAL or ON.
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        MfaConfiguration="OPTIONAL",
        SoftwareTokenMfaConfiguration={"Enabled": True},
    )
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="settings-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    user = "user-" + secrets.token_hex(4)
    password = "Pw9!" + secrets.token_urlsafe(12)
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=user,
        MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "email", "Value": "success@simulator.amazonses.com"},
            {"Name": "email_verified", "Value": "true"},
            {"Name": "phone_number", "Value": "+12065550123"},
        ],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=password, Permanent=True)
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=app,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": password},
    )["AuthenticationResult"]["AccessToken"]

    # Positive control: the signed-in user registers an SMS preference with that token.
    idp.set_user_settings(AccessToken=token, MFAOptions=_SMS)
    assert _admin_mfa(idp, pool_id, user) == _SMS, (
        f"expected the SMS preference after SetUserSettings, got {_admin_mfa(idp, pool_id, user)!r}"
    )

    idp.admin_reset_user_password(UserPoolId=pool_id, Username=user)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "RESET_REQUIRED", f"expected RESET_REQUIRED after the admin reset, got {status!r}"

    got = _refusal(lambda: idp.set_user_settings(AccessToken=token, MFAOptions=[]))
    assert got == ("PasswordResetRequiredException", _RESET_MSG), (
        f"expected PasswordResetRequiredException {_RESET_MSG!r} clearing MFA settings, got {got!r}"
    )
    kept = _admin_mfa(idp, pool_id, user)
    assert kept == _SMS, f"the refused call still changed the MFA preference: {kept!r}"

    # Restore: a permanent password confirms the user, and the identical call goes through.
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=password, Permanent=True)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "CONFIRMED", f"expected CONFIRMED after a permanent password, got {status!r}"
    idp.set_user_settings(AccessToken=token, MFAOptions=[])
    cleared = _admin_mfa(idp, pool_id, user)
    assert cleared == [], f"expected no MFA preference after the restored call, got {cleared!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
