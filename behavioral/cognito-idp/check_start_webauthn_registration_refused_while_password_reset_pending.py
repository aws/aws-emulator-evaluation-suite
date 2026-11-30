"""start-webauthn-registration-refused-while-password-reset-pending."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-webauthn-registration-refused-while-password-reset-pending"
GROUP = "webauthn"
SERVICES = ["cognito-idp"]

_RP_ID = "localhost"


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone(call, *codes):
    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _sign_in(idp, client_id, username, password):
    out = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )
    assert "AuthenticationResult" in out, f"sign-in for {username!r} returned a challenge: {out!r}"
    return out["AuthenticationResult"]["AccessToken"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A signed-in user whose password an administrator reset cannot start passkey registration:
    the token is refused with PasswordResetRequiredException until a new password is set, while a
    second user's token in the same pool keeps receiving creation options.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_StartWebAuthnRegistration.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-passkey-reset-"),
        UserPoolTier="ESSENTIALS",
        Policies={
            "PasswordPolicy": {"MinimumLength": 10},
            "SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]},
        },
        AccountRecoverySetting={"RecoveryMechanisms": [{"Priority": 1, "Name": "verified_email"}]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        WebAuthnConfiguration={"RelyingPartyId": _RP_ID, "UserVerification": "preferred"},
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-passkey-app-"),
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    first_pw, second_pw = "Kestrel-Harbor-41", "Lantern-Quarry-58"
    resetting, steady = "reset-candidate", "steady-member"
    for name, attrs in (
        (resetting, [{"Name": "email", "Value": "success@simulator.amazonses.com"},
                     {"Name": "email_verified", "Value": "true"}]),
        (steady, []),
    ):
        idp.admin_create_user(
            UserPoolId=pool_id, Username=name, UserAttributes=attrs, MessageAction="SUPPRESS",
        )
        idp.admin_set_user_password(
            UserPoolId=pool_id, Username=name, Password=first_pw, Permanent=True,
        )

    reset_token = _sign_in(idp, client_id, resetting, first_pw)
    steady_token = _sign_in(idp, client_id, steady, first_pw)

    before = idp.start_web_authn_registration(AccessToken=reset_token)["CredentialCreationOptions"]
    assert before.get("rp", {}).get("id") == _RP_ID, (
        f"creation options name relying party {before.get('rp')!r}, expected id {_RP_ID!r}"
    )
    assert before.get("user", {}).get("name") == resetting, (
        f"creation options name user {before.get('user')!r}, expected {resetting!r}"
    )

    idp.admin_reset_user_password(UserPoolId=pool_id, Username=resetting)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=resetting)["UserStatus"]
    assert status == "RESET_REQUIRED", f"after AdminResetUserPassword the user is {status!r}"

    got = _refusal(lambda: idp.start_web_authn_registration(AccessToken=reset_token))
    assert got == ("PasswordResetRequiredException", "Password reset required for the user"), (
        f"StartWebAuthnRegistration with the reset user's token answered {got!r}"
    )

    other = idp.start_web_authn_registration(AccessToken=steady_token)["CredentialCreationOptions"]
    assert other.get("user", {}).get("name") == steady, (
        f"the other user's creation options name {other.get('user')!r}, expected {steady!r}"
    )
    still = idp.admin_get_user(UserPoolId=pool_id, Username=resetting)["UserStatus"]
    assert still == "RESET_REQUIRED", f"the refused call moved the user to {still!r}"

    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=resetting, Password=second_pw, Permanent=True,
    )
    fresh_token = _sign_in(idp, client_id, resetting, second_pw)
    after = idp.start_web_authn_registration(AccessToken=fresh_token)["CredentialCreationOptions"]
    assert after.get("user", {}).get("name") == resetting, (
        f"after a new password the creation options name {after.get('user')!r}, expected {resetting!r}"
    )
    assert after.get("challenge") and after.get("challenge") != before.get("challenge"), (
        f"a later registration start reused or lacked a challenge: {after.get('challenge')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
