"""passkey-enrollment-without-relying-party-refused."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "passkey-enrollment-without-relying-party-refused"
GROUP = "webauthn"
SERVICES = ["cognito-idp"]

_RELYING_PARTY = "example.com"
_MISSING_MESSAGE = "No relying party Id or domain configured for the user pool."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)}")


def _passphrase() -> str:
    """A fresh password that satisfies the pool's relaxed policy."""
    return "Pk" + secrets.token_hex(12) + "!9"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A passkey-enabled pool with neither a relying-party id nor a domain refuses a signed-in
    user's StartWebAuthnRegistration with WebAuthnConfigurationMissingException, and the same
    token is served once a relying-party id is configured, with that id in the options.
    """
    idp = ctx.client("cognito-idp")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-pkrp-"),
        UserPoolTier="ESSENTIALS",
        Policies={
            "PasswordPolicy": {
                "MinimumLength": 8,
                "RequireUppercase": False,
                "RequireLowercase": False,
                "RequireNumbers": False,
                "RequireSymbols": False,
            },
            "SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]},
        },
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    assert "Domain" not in pool and "CustomDomain" not in pool, (
        f"a new pool reported a domain: {pool.get('Domain')!r} / {pool.get('CustomDomain')!r}"
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-behav-pkrp-app-"),
        ExplicitAuthFlows=[
            "ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"
        ],
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("sim2real-behav-pkrp-user-")
    password = _passphrase()
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )
    token = auth["AuthenticationResult"]["AccessToken"]

    # Positive control: the token is live and names this user.
    me = idp.get_user(AccessToken=token)
    assert me["Username"] == username, f"GetUser answered for {me['Username']!r}, not {username!r}"

    mfa = idp.get_user_pool_mfa_config(UserPoolId=pool_id)
    assert "RelyingPartyId" not in mfa.get("WebAuthnConfiguration", {}), (
        f"a fresh pool already carries a relying-party id: {mfa.get('WebAuthnConfiguration')!r}"
    )

    got = _refusal(lambda: idp.start_web_authn_registration(AccessToken=token))
    assert got == ("WebAuthnConfigurationMissingException", _MISSING_MESSAGE), (
        f"enrolling a passkey with no relying party or domain answered {got!r}"
    )

    listed = idp.list_web_authn_credentials(AccessToken=token)["Credentials"]
    assert listed == [], f"the refused enrollment left {len(listed)} credential(s)"

    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        WebAuthnConfiguration={"RelyingPartyId": _RELYING_PARTY, "UserVerification": "preferred"},
    )
    configured = idp.get_user_pool_mfa_config(UserPoolId=pool_id)["WebAuthnConfiguration"]
    assert configured.get("RelyingPartyId") == _RELYING_PARTY, (
        f"the pool reports relying-party id {configured.get('RelyingPartyId')!r}, "
        f"expected {_RELYING_PARTY!r}"
    )

    options = idp.start_web_authn_registration(AccessToken=token)["CredentialCreationOptions"]
    assert options["rp"]["id"] == _RELYING_PARTY, (
        f"creation options name relying party {options['rp'].get('id')!r}, "
        f"expected {_RELYING_PARTY!r}"
    )
    assert options["user"]["name"] == username, (
        f"creation options name user {options['user'].get('name')!r}, expected {username!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
