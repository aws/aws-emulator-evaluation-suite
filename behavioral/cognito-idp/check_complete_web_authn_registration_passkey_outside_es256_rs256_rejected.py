"""complete-web-authn-registration-passkey-outside-es256-rs256-rejected."""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from behavioral_harness import tags

CHECK = "complete-web-authn-registration-passkey-outside-es256-rs256-rejected"
GROUP = "passkey-registration"
SERVICES = ["cognito-idp"]

_RP_ID = "localhost"
_INVALID = ("InvalidParameterException", "Credential data is not valid")


def _cbor(item) -> bytes:
    """Minimal CBOR for ints, byte strings, text strings, lists and maps."""

    def head(major: int, length: int) -> bytes:
        if length < 24:
            return bytes([major << 5 | length])
        for code, fmt in ((24, ">B"), (25, ">H"), (26, ">I"), (27, ">Q")):
            if length < 1 << (8 * struct.calcsize(fmt)):
                return bytes([major << 5 | code]) + struct.pack(fmt, length)
        raise ValueError(f"CBOR length {length} too large")

    if isinstance(item, int):
        return head(0, item) if item >= 0 else head(1, -1 - item)
    if isinstance(item, bytes):
        return head(2, len(item)) + item
    if isinstance(item, str):
        raw = item.encode()
        return head(3, len(raw)) + raw
    if isinstance(item, list):
        return head(4, len(item)) + b"".join(_cbor(x) for x in item)
    if isinstance(item, dict):
        return head(5, len(item)) + b"".join(_cbor(k) + _cbor(v) for k, v in item.items())
    raise TypeError(f"no CBOR encoding for {type(item).__name__}")


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _cose_key(alg: int) -> dict:
    """A fresh public key in COSE_Key form for COSE algorithm alg."""
    if alg == -7:
        nums = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
        return {1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")}
    if alg == -35:
        nums = ec.generate_private_key(ec.SECP384R1()).public_key().public_numbers()
        return {1: 2, 3: -35, -1: 2, -2: nums.x.to_bytes(48, "big"), -3: nums.y.to_bytes(48, "big")}
    if alg == -257:
        nums = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_numbers()
        return {1: 3, 3: -257, -1: nums.n.to_bytes(256, "big"), -2: nums.e.to_bytes(3, "big")}
    if alg == -8:
        raw = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return {1: 1, 3: -8, -1: 6, -2: raw}
    raise ValueError(f"no key builder for COSE algorithm {alg}")


def _attest(options: dict, alg: int) -> tuple[str, dict]:
    """A 'none'-attestation registration response to options for a new key of algorithm alg."""
    cred_id = secrets.token_bytes(24)
    client_data = json.dumps(
        {"type": "webauthn.create", "challenge": options["challenge"], "origin": f"https://{_RP_ID}"},
        separators=(",", ":"),
    ).encode()
    # rpIdHash | flags UP+UV+AT | signCount 0 | zero AAGUID | credential id | public key
    auth_data = (
        hashlib.sha256(_RP_ID.encode()).digest() + bytes([0x45]) + bytes(4) + bytes(16)
        + len(cred_id).to_bytes(2, "big") + cred_id + _cbor(_cose_key(alg))
    )
    attestation = _cbor({"fmt": "none", "attStmt": {}, "authData": auth_data})
    return _b64u(cred_id), {
        "id": _b64u(cred_id),
        "rawId": _b64u(cred_id),
        "type": "public-key",
        "clientExtensionResults": {},
        "response": {
            "clientDataJSON": _b64u(client_data),
            "attestationObject": _b64u(attestation),
            "transports": ["internal"],
        },
    }


def _refused(fn):
    """(code, message) of the ClientError fn raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """Passkeys whose public key is EdDSA (-8) or ES384 (-35) are refused and stored nowhere, while
    ES256 (-7) and RS256 (-257) passkeys built the same way register for the same user.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-authentication-flow-methods.html
    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_CompleteWebAuthnRegistration.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-pk-pool-"),
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        WebAuthnConfiguration={"RelyingPartyId": _RP_ID, "UserVerification": "preferred"},
    )
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-behav-pk-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = ctx.unique_name("sim2real-behav-pk-user-")
    secret = "Pk-" + secrets.token_hex(12) + "!Q7"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=secret, Permanent=True)
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": secret},
    )["AuthenticationResult"]["AccessToken"]

    def register(alg: int):
        options = idp.start_web_authn_registration(AccessToken=token)["CredentialCreationOptions"]
        cred_id, credential = _attest(options, alg)
        return cred_id, lambda: idp.complete_web_authn_registration(AccessToken=token, Credential=credential)

    def stored() -> set:
        listed = idp.list_web_authn_credentials(AccessToken=token)["Credentials"]
        return {c["CredentialId"] for c in listed}

    es256_id, complete = register(-7)
    complete()
    held = stored()
    assert held == {es256_id}, f"after an ES256 registration the user holds {held!r}"

    for alg in (-8, -35):
        refused_id, complete = register(alg)
        got = _refused(complete)
        assert got == _INVALID, f"a passkey with COSE algorithm {alg} answered {got!r}"
        held = stored()
        assert held == {es256_id}, f"after refusing COSE algorithm {alg} the user holds {held!r}"

    rs256_id, complete = register(-257)
    complete()
    held = stored()
    assert held == {es256_id, rs256_id}, f"after an RS256 registration the user holds {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
