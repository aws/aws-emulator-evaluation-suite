"""web-authn-answer-carrying-an-earlier-challenge-rejected."""
from __future__ import annotations

import base64
import hashlib
import json
import struct
import uuid

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from behavioral_harness import tags

CHECK = "web-authn-answer-carrying-an-earlier-challenge-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

RELYING_PARTY = "localhost"
PAGE_ORIGIN = "https://localhost"
FLAG_PRESENT = 0x01
FLAG_VERIFIED = 0x04
FLAG_ATTESTED = 0x40


def _undo(action, *gone: str):
    """Cleanup that runs ``action`` and raises unless the error says the resource is already gone."""

    def _run() -> None:
        try:
            action()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return _run


def _refusal(call) -> tuple:
    """``(code, message)`` of a refused call; an accepted call fails the check with its answer."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(answer)!r}")


def _url64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _cbor_item(major: int, length: int) -> bytes:
    """A CBOR head: major type and argument, in the shortest encoding."""
    if length < 24:
        return bytes([(major << 5) | length])
    for extra, fmt in ((24, ">B"), (25, ">H"), (26, ">I")):
        if length < 1 << (8 * struct.calcsize(fmt)):
            return bytes([(major << 5) | extra]) + struct.pack(fmt, length)
    raise ValueError(f"CBOR argument too large: {length}")


def _encode(obj) -> bytes:
    """Minimal CBOR for the attestation object and COSE key: ints, text, bytes and maps."""
    if isinstance(obj, int):
        return _cbor_item(0, obj) if obj >= 0 else _cbor_item(1, -1 - obj)
    if isinstance(obj, bytes):
        return _cbor_item(2, len(obj)) + obj
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        return _cbor_item(3, len(raw)) + raw
    if isinstance(obj, dict):
        body = b"".join(_encode(k) + _encode(v) for k, v in obj.items())
        return _cbor_item(5, len(obj)) + body
    raise TypeError(f"unsupported CBOR value {obj!r}")


def _authenticator_data(flags: int, tail: bytes = b"") -> bytes:
    return hashlib.sha256(RELYING_PARTY.encode()).digest() + bytes([flags]) + bytes(4) + tail


def _enrol(idp, token: str):
    """Register a fresh P-256 passkey for the token's user; returns (encoded credential id, key)."""
    challenge = idp.start_web_authn_registration(AccessToken=token)["CredentialCreationOptions"]["challenge"]
    key = ec.generate_private_key(ec.SECP256R1())
    nums = key.public_key().public_numbers()
    raw_id = hashlib.sha256(uuid.uuid4().bytes).digest()
    cose_key = _encode({1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")})
    credential_data = bytes(16) + struct.pack(">H", len(raw_id)) + raw_id + cose_key
    flags = FLAG_PRESENT | FLAG_VERIFIED | FLAG_ATTESTED
    att = _encode({"fmt": "none", "attStmt": {}, "authData": _authenticator_data(flags, credential_data)})
    collected = {"type": "webauthn.create", "challenge": challenge, "origin": PAGE_ORIGIN, "crossOrigin": False}
    idp.complete_web_authn_registration(
        AccessToken=token,
        Credential={
            "id": _url64(raw_id),
            "rawId": _url64(raw_id),
            "type": "public-key",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": _url64(json.dumps(collected).encode()),
                "attestationObject": _url64(att),
                "transports": ["internal"],
            },
        },
    )
    return _url64(raw_id), key


def _signed_answer(challenge: str, cred: str, key) -> str:
    """An AuthenticationResponseJSON over ``challenge``, signed by ``key``."""
    collected = json.dumps(
        {"type": "webauthn.get", "challenge": challenge, "origin": PAGE_ORIGIN, "crossOrigin": False}
    ).encode()
    auth = _authenticator_data(FLAG_PRESENT | FLAG_VERIFIED)
    sig = key.sign(auth + hashlib.sha256(collected).digest(), ec.ECDSA(hashes.SHA256()))
    return json.dumps(
        {
            "id": cred,
            "rawId": cred,
            "type": "public-key",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": _url64(collected),
                "authenticatorData": _url64(auth),
                "signature": _url64(sig),
            },
        }
    )


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A WEB_AUTHN answer correctly signed by the registered passkey but over an earlier sign-in's
    challenge is refused, while the answer over the session's own challenge issues tokens.
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-passkey-stale-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda p=pool: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException"))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool,
        WebAuthnConfiguration={"RelyingPartyId": RELYING_PARTY, "UserVerification": "preferred"},
    )
    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName=ctx.unique_name("sim2real-passkey-stale-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _undo(
            lambda p=pool, c=app: idp.delete_user_pool_client(UserPoolId=p, ClientId=c),
            "ResourceNotFoundException",
        )
    )

    owner = ctx.unique_name("sim2real-passkey-owner-")
    secret = f"Pw3^{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool, Username=owner, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _undo(
            lambda p=pool, u=owner: idp.admin_delete_user(UserPoolId=p, Username=u),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(UserPoolId=pool, Username=owner, Password=secret, Permanent=True)
    token = idp.initiate_auth(
        ClientId=app,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": owner, "PASSWORD": secret},
    )["AuthenticationResult"]["AccessToken"]
    cred, key = _enrol(idp, token)

    def begin() -> tuple:
        resp = idp.initiate_auth(
            ClientId=app,
            AuthFlow="USER_AUTH",
            AuthParameters={"USERNAME": owner, "PREFERRED_CHALLENGE": "WEB_AUTHN"},
        )
        assert resp.get("ChallengeName") == "WEB_AUTHN", (
            f"USER_AUTH preferring WEB_AUTHN answered {resp.get('ChallengeName')!r}"
        )
        options = json.loads(resp["ChallengeParameters"]["CREDENTIAL_REQUEST_OPTIONS"])
        return resp["Session"], options["challenge"]

    def respond(session: str, credential: str) -> dict:
        return idp.respond_to_auth_challenge(
            ClientId=app,
            ChallengeName="WEB_AUTHN",
            Session=session,
            ChallengeResponses={"USERNAME": owner, "CREDENTIAL": credential},
        )

    _, earlier = begin()
    session, current = begin()
    assert earlier != current, "two WEB_AUTHN sign-ins were handed the same challenge"

    got = _refusal(lambda: respond(session, _signed_answer(earlier, cred, key)))
    expected = ("InvalidParameterException", "Challenge does not match")
    assert got == expected, f"the answer over the earlier challenge gave {got!r}, expected {expected!r}"

    listed = idp.list_web_authn_credentials(AccessToken=token)["Credentials"]
    assert [c["CredentialId"] for c in listed] == [cred], (
        f"the refused answer changed the passkeys to {[c['CredentialId'] for c in listed]!r}"
    )

    fresh_session, fresh = begin()
    done = respond(fresh_session, _signed_answer(fresh, cred, key))
    assert "ChallengeName" not in done, f"the matching answer gave challenge {done.get('ChallengeName')!r}"
    who = idp.get_user(AccessToken=done["AuthenticationResult"]["AccessToken"])["Username"]
    assert who == owner, f"the passkey token resolved to {who!r}, expected the passkey owner"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
