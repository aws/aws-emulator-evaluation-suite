"""complete-webauthn-registration-foreign-rp-id-hash-rejected."""
from __future__ import annotations

import base64
import hashlib
import json
import os

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-webauthn-registration-foreign-rp-id-hash-rejected"
GROUP = "error-semantics"
SERVICES = ["cognito-idp"]

_RP_ID = "example.com"
_OTHER_RP_ID = "example.org"
_SECRET = "Pk-Reg-Check-7731!"

# NIST P-256 prime and base point; the authenticator key below is 2G, a valid curve point.
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def _double(point):
    """Affine doubling on P-256."""
    x, y = point
    slope = (3 * x * x + _A) * pow(2 * y, -1, _P) % _P
    x2 = (slope * slope - 2 * x) % _P
    return x2, (slope * (x - x2) - y) % _P


def _enc_head(major: int, length: int) -> bytes:
    if length < 24:
        return bytes([major << 5 | length])
    for extra, width in ((24, 1), (25, 2), (26, 4)):
        if length < 1 << (8 * width):
            return bytes([major << 5 | extra]) + length.to_bytes(width, "big")
    raise ValueError(f"length {length} too large for this encoder")


def _cbor(obj) -> bytes:
    """CBOR for the attestation object: ints, bytes, text and maps."""
    if isinstance(obj, int):
        return _enc_head(0, obj) if obj >= 0 else _enc_head(1, -1 - obj)
    if isinstance(obj, bytes):
        return _enc_head(2, len(obj)) + obj
    if isinstance(obj, str):
        data = obj.encode()
        return _enc_head(3, len(data)) + data
    if isinstance(obj, dict):
        return _enc_head(5, len(obj)) + b"".join(_cbor(k) + _cbor(v) for k, v in obj.items())
    raise TypeError(f"cannot encode {type(obj).__name__}")


def _unpadded(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _attestation(challenge: str, hashed_rp_id: str) -> tuple[dict, str]:
    """A "none"-format registration response whose authenticator data hashes ``hashed_rp_id``."""
    qx, qy = _double(_G)
    public_key = _cbor({1: 2, 3: -7, -1: 1, -2: qx.to_bytes(32, "big"), -3: qy.to_bytes(32, "big")})
    cred_id = os.urandom(24)
    auth_data = (
        hashlib.sha256(hashed_rp_id.encode()).digest()
        + b"\x45"  # user present, user verified, attested credential data
        + b"\x00\x00\x00\x00"
        + bytes(16)
        + len(cred_id).to_bytes(2, "big")
        + cred_id
        + public_key
    )
    client_data = json.dumps(
        {"type": "webauthn.create", "challenge": challenge, "origin": f"https://{_RP_ID}"}
    ).encode()
    attestation = _cbor({"fmt": "none", "attStmt": {}, "authData": auth_data})
    encoded_id = _unpadded(cred_id)
    return {
        "id": encoded_id,
        "rawId": encoded_id,
        "type": "public-key",
        "response": {
            "clientDataJSON": _unpadded(client_data),
            "attestationObject": _unpadded(attestation),
            "transports": ["hybrid"],
        },
        "authenticatorAttachment": "cross-platform",
        "clientExtensionResults": {},
    }, encoded_id


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _passkey_ids(idp, token) -> list:
    ids, kwargs = [], {}
    while True:
        page = idp.list_web_authn_credentials(AccessToken=token, **kwargs)
        ids.extend(c["CredentialId"] for c in page["Credentials"])
        if not page.get("NextToken"):
            return ids
        kwargs = {"NextToken": page["NextToken"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A passkey whose authenticator data hashes another relying party ID is refused with
    WebAuthnRelyingPartyMismatchException and stored nowhere; the same ceremony hashing the
    pool's relying party ID registers exactly that credential."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-rpid-"),
        UserPoolTags={"sim2real": CHECK},
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]}},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda: idp.delete_user_pool(UserPoolId=pool_id))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        WebAuthnConfiguration={"RelyingPartyId": _RP_ID, "UserVerification": "preferred"},
    )
    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-behav-rpid-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app_id))
    user = ctx.unique_name("sim2real-behav-rpid-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_SECRET, Permanent=True)
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=app_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _SECRET},
    )["AuthenticationResult"]["AccessToken"]

    options = idp.start_web_authn_registration(AccessToken=token)["CredentialCreationOptions"]
    assert options["rp"]["id"] == _RP_ID, f"creation options name rp {options['rp']!r}"
    own, own_id = _attestation(options["challenge"], _RP_ID)
    idp.complete_web_authn_registration(AccessToken=token, Credential=own)
    stored = _passkey_ids(idp, token)
    assert stored == [own_id], f"expected only the matching credential {own_id!r}, listed {stored!r}"

    options = idp.start_web_authn_registration(AccessToken=token)["CredentialCreationOptions"]
    foreign, _ = _attestation(options["challenge"], _OTHER_RP_ID)
    got = _refusal(lambda: idp.complete_web_authn_registration(AccessToken=token, Credential=foreign))
    expected = (
        "WebAuthnRelyingPartyMismatchException",
        "Credential's relying party id does not match with the configured value",
    )
    assert got == expected, (
        f"a credential hashing {_OTHER_RP_ID!r} answered {got!r}"
    )
    stored = _passkey_ids(idp, token)
    assert stored == [own_id], f"the refused credential changed the stored passkeys: {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
