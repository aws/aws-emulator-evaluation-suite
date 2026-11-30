"""set-user-settings-rejects-non-phone-mfa-attribute."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-user-settings-rejects-non-phone-mfa-attribute"
GROUP = "mfa"
SERVICES = ["cognito-idp"]

_SECRET = "Pz5&kVc7!rNe1w"
_INBOX = "success@simulator.amazonses.com"
_PHONE = "+12065550142"


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(undo, *absent: str):
    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return _run


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SetUserSettings accepts only phone_number as an MFA option's attribute: an SMS option on
    phone_number is stored, and naming email is refused and leaves that stored option in place.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_MFAOptionType.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mfaattr-pool-"),
        UserPoolTags={"sim2real": "settings-mfa-attribute"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        MfaConfiguration="OPTIONAL",
        SoftwareTokenMfaConfiguration={"Enabled": True},
    )

    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="mfaattr-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    member = ctx.unique_name("attr-member-")
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=member,
        MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "email", "Value": _INBOX},
            {"Name": "email_verified", "Value": "true"},
            {"Name": "phone_number", "Value": _PHONE},
        ],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=member, Password=_SECRET, Permanent=True)
    access = idp.initiate_auth(
        ClientId=app_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": _SECRET},
    )["AuthenticationResult"]["AccessToken"]

    # Positive control: the legal neighbour, an SMS option on phone_number, is stored.
    on_phone = [{"DeliveryMedium": "SMS", "AttributeName": "phone_number"}]
    idp.set_user_settings(AccessToken=access, MFAOptions=on_phone)
    stored = idp.get_user(AccessToken=access).get("MFAOptions")
    assert stored == on_phone, f"after writing an SMS option on phone_number GetUser read MFAOptions {stored!r}"

    got = _refusal(
        lambda: idp.set_user_settings(
            AccessToken=access, MFAOptions=[{"DeliveryMedium": "SMS", "AttributeName": "email"}]
        )
    )
    assert got == ("InvalidParameterException", "Only phone_number attribute is currently supported as a MFA option."), (
        f"SetUserSettings naming the email attribute answered {got!r}"
    )

    me = idp.get_user(AccessToken=access)
    assert me.get("MFAOptions") == on_phone, f"after the refused write GetUser read MFAOptions {me.get('MFAOptions')!r}"
    attrs = {a["Name"]: a["Value"] for a in me["UserAttributes"]}
    assert attrs.get("email") == _INBOX, f"the user's email attribute read {attrs.get('email')!r} after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
