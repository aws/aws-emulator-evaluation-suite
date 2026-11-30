"""complete-webauthn-registration-foreign-origin-rejected."""
from __future__ import annotations

import base64
import hashlib
import json
import struct

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-webauthn-registration-foreign-origin-rejected"
GROUP = "passkeys"
SERVICES = ["cognito-idp"]

_RP_ID = "example.com"
_FOREIGN_ORIGIN = "https://signin.example.net"
_SECRET = "Pk3%dWq8!nZs-4Lr"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _guarded(undo, *gone_codes):
    """Cleanup running ``undo``; only the resource's own not-found codes are swallowed."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _head(major: int, length: int) -> bytes:
    """A CBOR item head for ``major`` with argument ``length`` (lengths below 65536)."""
    if length < 24:
        return bytes([major << 5 | length])
    if length < 0x100:
        return bytes([major << 5 | 24, length])
    return bytes([major << 5 | 25]) + struct.pack(">H", length)


def _cbor(item) -> bytes:
    """CBOR for the ints, byte strings, text and maps an attestation object holds."""
    if isinstance(item, int):
        return _head(0, item) if item >= 0 else _head(1, -1 - item)
    if isinstance(item, bytes):
        return _head(2, len(item)) + item
    if isinstance(item, str):
        return _head(3, len(item.encode())) + item.encode()
    body = b"".join(_cbor(k) + _cbor(v) for k, v in item.items())
    return _head(5, len(item)) + body


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _attestation(options: dict, origin: str, ec) -> dict:
    """A 'none'-format registration response for ``options`` whose client data names ``origin``."""
    numbers = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    cose = _cbor({1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, "big"),
                  -3: numbers.y.to_bytes(32, "big")})
    cred_id = hashlib.sha256(numbers.x.to_bytes(32, "big")).digest()
    auth_data = (
        hashlib.sha256(options["rp"]["id"].encode()).digest()
        + b"\x45"  # user present, user verified, attested credential data included
        + b"\x00\x00\x00\x00"
        + bytes(16)
        + struct.pack(">H", len(cred_id))
        + cred_id
        + cose
    )
    client_data = json.dumps(
        {"type": "webauthn.create", "challenge": options["challenge"], "origin": origin,
         "crossOrigin": False}
    ).encode()
    return {
        "id": _b64u(cred_id),
        "rawId": _b64u(cred_id),
        "type": "public-key",
        "clientExtensionResults": {},
        "authenticatorAttachment": "cross-platform",
        "response": {
            "transports": ["usb"],
            "clientDataJSON": _b64u(client_data),
            "attestationObject": _b64u(_cbor({"fmt": "none", "attStmt": {}, "authData": auth_data})),
        },
    }


def _credential_ids(idp, token):
    """Every passkey credential id ListWebAuthnCredentials returns, across pages."""
    ids, page = [], {}
    while True:
        answer = idp.list_web_authn_credentials(AccessToken=token, **page)
        ids.extend(c["CredentialId"] for c in answer["Credentials"])
        if not answer.get("NextToken"):
            return ids
        page = {"NextToken": answer["NextToken"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A passkey registration whose client data names an origin outside the relying party ID is
    refused with WebAuthnOriginNotAllowedException and stores nothing; the RP's own origin registers.
    """
    from cryptography.hazmat.primitives.asymmetric import ec

    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-pkorigin-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": "webauthn-foreign-origin"},
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]}},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _guarded(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException")
    )
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        WebAuthnConfiguration={"RelyingPartyId": _RP_ID, "UserVerification": "preferred"},
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="passkey-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_USER_AUTH",
                           "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    user = ctx.unique_name("pk-user-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS", TemporaryPassword=_SECRET
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_SECRET, Permanent=True)
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _SECRET},
    )["AuthenticationResult"]["AccessToken"]

    options = idp.start_web_authn_registration(AccessToken=token)["CredentialCreationOptions"]
    assert options["rp"]["id"] == _RP_ID, (
        f"creation options name relying party {options['rp'].get('id')!r}, expected {_RP_ID!r}"
    )
    foreign = _attestation(options, _FOREIGN_ORIGIN, ec)
    refused = _refusal(
        lambda: idp.complete_web_authn_registration(AccessToken=token, Credential=foreign)
    )
    expected = ("WebAuthnOriginNotAllowedException", "The origin is not allowed")
    assert refused == expected, (
        f"registration from {_FOREIGN_ORIGIN!r} answered {refused!r}, expected {expected!r}"
    )
    assert _credential_ids(idp, token) == [], "a refused registration left a stored passkey"

    options = idp.start_web_authn_registration(AccessToken=token)["CredentialCreationOptions"]
    own = _attestation(options, f"https://{_RP_ID}", ec)
    idp.complete_web_authn_registration(AccessToken=token, Credential=own)
    stored = _credential_ids(idp, token)
    assert stored == [own["id"]], (
        f"after registering from the RP's own origin the user lists {stored!r}, expected [{own['id']!r}]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
