"""delete-passkey-refused-while-password-reset-required."""
from __future__ import annotations

import base64
import hashlib
import json
import os

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-passkey-refused-while-password-reset-required"
GROUP = "passkeys"
SERVICES = ["cognito-idp"]

_FIRST_PASSWORD = "Wq3!hTz8#Lm5pVc"
_SECOND_PASSWORD = "Nd6@yBr1$Kx4sJf"


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _cbor(value) -> bytes:
    """CBOR for the int, bytes, text and map values an attestation object holds."""
    def head(major: int, n: int) -> bytes:
        if n < 24:
            return bytes([major << 5 | n])
        for extra, size in ((24, 1), (25, 2), (26, 4)):
            if n < 1 << (8 * size):
                return bytes([major << 5 | extra]) + n.to_bytes(size, "big")
        raise ValueError(n)

    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        data = value.encode()
        return head(3, len(data)) + data
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(_cbor(k) + _cbor(v) for k, v in value.items())
    raise TypeError(type(value))


def _passkey(options: dict, ec) -> tuple[str, dict]:
    """A 'none'-attestation registration response for ``options``; returns (credential id, body)."""
    rp_id = options["rp"]["id"]
    key = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    cose = {1: 2, 3: -7, -1: 1, -2: key.x.to_bytes(32, "big"), -3: key.y.to_bytes(32, "big")}
    cred_id = os.urandom(32)
    auth_data = (
        hashlib.sha256(rp_id.encode()).digest()
        + bytes([0x45])  # user present, user verified, attested credential data
        + (0).to_bytes(4, "big")
        + bytes(16)
        + len(cred_id).to_bytes(2, "big")
        + cred_id
        + _cbor(cose)
    )
    client_data = json.dumps({
        "type": "webauthn.create",
        "challenge": options["challenge"],
        "origin": f"https://{rp_id}",
        "crossOrigin": False,
    }).encode()
    attestation = _cbor({"fmt": "none", "attStmt": {}, "authData": auth_data})
    body = {
        "id": _b64u(cred_id),
        "rawId": _b64u(cred_id),
        "type": "public-key",
        "response": {
            "clientDataJSON": _b64u(client_data),
            "attestationObject": _b64u(attestation),
            "transports": ["internal"],
        },
        "clientExtensionResults": {},
        "authenticatorAttachment": "platform",
    }
    return _b64u(cred_id), body


def _sign_in(idp, pool_id: str, client_id: str, username: str, password: str) -> str:
    return idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["AccessToken"]


def _credential_ids(idp, token: str) -> list[str]:
    ids, kwargs = [], {}
    while True:
        page = idp.list_web_authn_credentials(AccessToken=token, **kwargs)
        ids += [c["CredentialId"] for c in page["Credentials"]]
        if not page.get("NextToken"):
            return ids
        kwargs = {"NextToken": page["NextToken"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A token issued before an admin password reset cannot delete the user's passkey: the delete is
    refused with PasswordResetRequiredException, the passkey survives, and after a new password it goes.
    """
    from fidelity_tests_runner import RequiredToolMissing

    try:
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError:
        raise RequiredToolMissing(["cryptography"], what="python module") from None

    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-passkey-reset-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]}},
        UserPoolTags={"sim2real": "passkey-delete-reset-required"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    prefix = ctx.unique_name("sim2real-pkr-").lower().replace("_", "-")
    idp.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id)
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_domain(Domain=prefix, UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    rp_id = f"{prefix}.auth.{ctx.region}.amazoncognito.com"
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        WebAuthnConfiguration={"RelyingPartyId": rp_id, "UserVerification": "preferred"},
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-pkr-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_USER_AUTH",
                           "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    username = ctx.unique_name("sim2real-pkr-user-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": "success@simulator.amazonses.com"},
                        {"Name": "email_verified", "Value": "true"}],
    )
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                             "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_FIRST_PASSWORD,
                                Permanent=True)
    old_token = _sign_in(idp, pool_id, client_id, username, _FIRST_PASSWORD)

    options = idp.start_web_authn_registration(AccessToken=old_token)["CredentialCreationOptions"]
    cred_id, body = _passkey(options, ec)
    idp.complete_web_authn_registration(AccessToken=old_token, Credential=body)
    listed = _credential_ids(idp, old_token)
    assert listed == [cred_id], f"after registration the passkeys listed were {listed!r}"

    idp.admin_reset_user_password(UserPoolId=pool_id, Username=username)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "RESET_REQUIRED", f"user status after the admin reset was {status!r}"

    got = _refusal(lambda: idp.delete_web_authn_credential(AccessToken=old_token,
                                                           CredentialId=cred_id))
    assert got == ("PasswordResetRequiredException", "Password reset required for the user"), (
        f"deleting the passkey with a pre-reset token gave {got!r}"
    )

    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_SECOND_PASSWORD,
                                Permanent=True)
    new_token = _sign_in(idp, pool_id, client_id, username, _SECOND_PASSWORD)
    survived = _credential_ids(idp, new_token)
    assert survived == [cred_id], f"after the refused delete the passkeys listed were {survived!r}"

    idp.delete_web_authn_credential(AccessToken=new_token, CredentialId=cred_id)
    remaining = _credential_ids(idp, new_token)
    assert remaining == [], f"after deleting the passkey the list still held {remaining!r}"
    again = _refusal(lambda: idp.delete_web_authn_credential(AccessToken=new_token,
                                                             CredentialId=cred_id))
    assert again == ("ResourceNotFoundException", "The credential does not exist"), (
        f"deleting the passkey a second time gave {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
