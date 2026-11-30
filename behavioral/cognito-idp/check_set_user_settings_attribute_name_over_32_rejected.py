"""set-user-settings-attribute-name-over-32-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-user-settings-attribute-name-over-32-rejected"
GROUP = "mfa-settings"
SERVICES = ["cognito-idp"]

_LEGAL = [{"DeliveryMedium": "SMS", "AttributeName": "phone_number"}]


def _refused(call) -> tuple[str, str]:
    """The (code, message) a refused ``call`` answers; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused, yet it answered {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where only the resource's own not-found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sms_option(name: str) -> list[dict]:
    return [{"DeliveryMedium": "SMS", "AttributeName": name}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A signed-in user's SetUserSettings refuses an MFA AttributeName of 33 characters on its
    length bound and one of 32 as not phone_number, and neither replaces the stored SMS option.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-mfaname-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        MfaConfiguration="OPTIONAL",
        SoftwareTokenMfaConfiguration={"Enabled": True},
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="settings-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    username = "richard.roe"
    password = f"Pw-{secrets.token_hex(8)}-Zz9!"
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "phone_number", "Value": "+12065550137"},
                        {"Name": "phone_number_verified", "Value": "true"}],
    )
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                             "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)

    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )
    assert "ChallengeName" not in auth, f"sign-in answered a challenge: {auth.get('ChallengeName')!r}"
    token = auth["AuthenticationResult"]["AccessToken"]

    idp.set_user_settings(AccessToken=token, MFAOptions=_LEGAL)
    stored = idp.get_user(AccessToken=token).get("MFAOptions")
    assert stored == _LEGAL, f"after the phone_number option GetUser reports {stored!r}"

    over = "sms_code_destination_attribute_xy"
    assert len(over) == 33, f"the over-long name has {len(over)} characters"
    got = _refused(lambda: idp.set_user_settings(AccessToken=token, MFAOptions=_sms_option(over)))
    assert got == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{over}' at 'mFAOptions.1.member.attributeName' "
        "failed to satisfy constraint: Member must have length less than or equal to 32",
    ), f"a 33-character AttributeName was refused as {got!r}"

    at_bound = over[:32]
    got = _refused(
        lambda: idp.set_user_settings(AccessToken=token, MFAOptions=_sms_option(at_bound)))
    assert got == (
        "InvalidParameterException",
        "Only phone_number attribute is currently supported as a MFA option.",
    ), f"a 32-character AttributeName was refused as {got!r}"

    own_view = idp.get_user(AccessToken=token).get("MFAOptions")
    assert own_view == _LEGAL, f"after the refused calls GetUser reports {own_view!r}"
    admin_view = idp.admin_get_user(UserPoolId=pool_id, Username=username).get("MFAOptions")
    assert admin_view == _LEGAL, f"after the refused calls AdminGetUser reports {admin_view!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
