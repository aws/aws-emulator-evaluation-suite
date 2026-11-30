"""set-user-settings-refused-while-pool-mfa-off."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-user-settings-refused-while-pool-mfa-off"
GROUP = "auth"
SERVICES = ["cognito-idp"]

_SMS_OPTION = [{"DeliveryMedium": "SMS", "AttributeName": "phone_number"}]


def _refusal(fn):
    """(code, message) of the ClientError fn raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """While the pool's MFA is OFF a user's SetUserSettings for SMS is refused and stores nothing;
    after the pool allows optional MFA the identical call with the same token is stored."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mfa-off-settings-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": "mfa-off-settings"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(lambda c=client_id: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=c))

    username = ctx.unique_name("member-")
    secret = "Mfa-Off-Settings-4k!"
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "phone_number", "Value": "+12065550133"},
            {"Name": "phone_number_verified", "Value": "true"},
        ],
    )
    ctx.on_cleanup(lambda u=username: idp.admin_delete_user(UserPoolId=pool_id, Username=u))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=secret, Permanent=True)
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": secret},
    )["AuthenticationResult"]["AccessToken"]

    mfa = idp.get_user_pool_mfa_config(UserPoolId=pool_id)["MfaConfiguration"]
    assert mfa == "OFF", f"a new pool's MfaConfiguration reads {mfa!r}, not OFF"
    assert idp.get_user(AccessToken=token)["Username"] == username, "the token does not name the user"

    refused = _refusal(lambda: idp.set_user_settings(AccessToken=token, MFAOptions=_SMS_OPTION))
    expected = ("InvalidParameterException", "Cannot change the MFA setting when the user pool MFA is off.")
    assert refused == expected, f"SetUserSettings with pool MFA OFF should give {expected!r}, got {refused!r}"
    unchanged = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    assert unchanged.get("MFAOptions", []) == [], (
        f"the refused SetUserSettings left MFAOptions {unchanged.get('MFAOptions')!r}"
    )

    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="OPTIONAL", SoftwareTokenMfaConfiguration={"Enabled": True}
    )
    idp.set_user_settings(AccessToken=token, MFAOptions=_SMS_OPTION)
    stored = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    assert stored.get("MFAOptions") == _SMS_OPTION, (
        f"after MFA became OPTIONAL SetUserSettings should store {_SMS_OPTION!r}, "
        f"AdminGetUser reads {stored.get('MFAOptions')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
