"""admin-user-auth-preferred-web-authn-assertion-issues-tokens."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import struct

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from behavioral_harness import tags

CHECK = "admin-user-auth-preferred-web-authn-assertion-issues-tokens"
GROUP = "authentication"
SERVICES = ["cognito-idp"]

_TAG = {"sim2real": "admin-user-auth-preferred-web-authn"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _unpad_b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _from_b64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _cbor(value) -> bytes:
    """Deterministic CBOR for unsigned/negative ints, byte and text strings and maps."""

    def head(major: int, n: int) -> bytes:
        if n < 24:
            return bytes([major << 5 | n])
        for extra, fmt in ((24, ">B"), (25, ">H"), (26, ">I")):
            if n < 1 << (8 * struct.calcsize(fmt)):
                return bytes([major << 5 | extra]) + struct.pack(fmt, n)
        raise ValueError(f"length {n} too large")

    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -value - 1)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        encoded = value.encode()
        return head(3, len(encoded)) + encoded
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(_cbor(k) + _cbor(v) for k, v in value.items())
    raise TypeError(type(value).__name__)


class _SoftwarePasskey:
    """An ES256 authenticator that answers WebAuthn create and get ceremonies."""

    def __init__(self, rp_id: str) -> None:
        self.rp_id = rp_id
        self.origin = f"https://{rp_id}"
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.raw_id = secrets.token_bytes(32)
        self.rp_hash = hashlib.sha256(rp_id.encode()).digest()

    def _client_data(self, kind: str, challenge: str) -> bytes:
        return json.dumps(
            {"type": kind, "challenge": challenge, "origin": self.origin, "crossOrigin": False},
            separators=(",", ":"),
        ).encode()

    def attest(self, challenge: str) -> dict:
        pub = self.key.public_key().public_numbers()
        cose = {1: 2, 3: -7, -1: 1, -2: pub.x.to_bytes(32, "big"), -3: pub.y.to_bytes(32, "big")}
        # flags 0x45: user present, user verified, attested credential data included
        auth_data = (
            self.rp_hash + b"\x45" + struct.pack(">I", 0) + bytes(16)
            + struct.pack(">H", len(self.raw_id)) + self.raw_id + _cbor(cose)
        )
        att = _cbor({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {
            "id": _unpad_b64url(self.raw_id),
            "rawId": _unpad_b64url(self.raw_id),
            "type": "public-key",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": _unpad_b64url(self._client_data("webauthn.create", challenge)),
                "attestationObject": _unpad_b64url(att),
                "transports": ["internal"],
            },
            "authenticatorAttachment": "platform",
        }

    def assert_(self, challenge: str) -> dict:
        auth_data = self.rp_hash + b"\x05" + struct.pack(">I", 1)
        client_data = self._client_data("webauthn.get", challenge)
        sig = self.key.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        return {
            "id": _unpad_b64url(self.raw_id),
            "rawId": _unpad_b64url(self.raw_id),
            "type": "public-key",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": _unpad_b64url(client_data),
                "authenticatorData": _unpad_b64url(auth_data),
                "signature": _unpad_b64url(sig),
            },
            "authenticatorAttachment": "platform",
        }


def _jwt_claims(token: str) -> dict:
    return json.loads(_from_b64url(token.split(".")[1]))


def _new_member(ctx, idp, pool_id: str, password: str) -> str:
    name = ctx.unique_name("sim2real-pk-member-").lower()
    idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=password, Permanent=True)
    return name


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """AdminInitiateAuth USER_AUTH preferring WEB_AUTHN answers a passkey holder with a WEB_AUTHN
    challenge naming that credential, whose signed assertion signs in through
    AdminRespondToAuthChallenge, while a user without a passkey gets SELECT_CHALLENGE instead.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminInitiateAuth.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pk-admin-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]}},
        UserPoolTags=_TAG,
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert pool_id.startswith(f"{ctx.region}_"), f"pool id {pool_id!r} does not carry the region prefix"

    prefix = ctx.unique_name("sim2real-pkadm-").lower()
    idp.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id)
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_domain(Domain=prefix, UserPoolId=pool_id), "ResourceNotFoundException"
    ))
    rp_id = f"{prefix}.auth.{ctx.region}.amazoncognito.com"
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        MfaConfiguration="OFF",
        WebAuthnConfiguration={"RelyingPartyId": rp_id, "UserVerification": "preferred"},
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="passkey-admin-app",
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), f"client id {client_id!r} is off the model pattern"

    password = "Pk9#" + secrets.token_hex(10)
    holder = _new_member(ctx, idp, pool_id, password)
    bare = _new_member(ctx, idp, pool_id, password)

    signed_in = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": holder, "PASSWORD": password},
    )["AuthenticationResult"]["AccessToken"]
    options = idp.start_web_authn_registration(AccessToken=signed_in)["CredentialCreationOptions"]
    assert options["rp"]["id"] == rp_id, f"registration options name rp {options['rp']!r}, expected {rp_id!r}"
    passkey = _SoftwarePasskey(rp_id)
    idp.complete_web_authn_registration(AccessToken=signed_in, Credential=passkey.attest(options["challenge"]))

    fallback = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="USER_AUTH",
        AuthParameters={"USERNAME": bare, "PREFERRED_CHALLENGE": "WEB_AUTHN"},
    )
    assert fallback.get("ChallengeName") == "SELECT_CHALLENGE", (
        f"a user with no passkey preferring WEB_AUTHN got {fallback.get('ChallengeName')!r}, "
        "expected SELECT_CHALLENGE"
    )
    offered = fallback.get("AvailableChallenges") or []
    assert "PASSWORD" in offered and "WEB_AUTHN" not in offered, (
        f"a user with no passkey was offered {offered!r}; expected PASSWORD and no WEB_AUTHN"
    )

    challenge = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="USER_AUTH",
        AuthParameters={"USERNAME": holder, "PREFERRED_CHALLENGE": "WEB_AUTHN"},
    )
    assert challenge.get("ChallengeName") == "WEB_AUTHN", (
        f"the passkey holder preferring WEB_AUTHN got {challenge.get('ChallengeName')!r}, expected WEB_AUTHN"
    )
    session = challenge.get("Session") or ""
    assert 20 <= len(session) <= 4096, (
        f"the WEB_AUTHN challenge carried a session of length {len(session)}, outside SessionType's 20-4096"
    )
    request = json.loads(challenge["ChallengeParameters"]["CREDENTIAL_REQUEST_OPTIONS"])
    assert request.get("rpId") == rp_id, f"assertion options name rpId {request.get('rpId')!r}, expected {rp_id!r}"
    allowed = {c.get("id") for c in request.get("allowCredentials", [])}
    assert _unpad_b64url(passkey.raw_id) in allowed, (
        f"allowCredentials lists {len(allowed)} id(s), none of them the registered credential"
    )
    nonce = request.get("challenge") or ""
    assert _from_b64url(nonce), f"assertion challenge {nonce!r} decodes to no bytes"
    assert nonce != options["challenge"], "the sign-in challenge repeats the registration challenge"

    result = idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="WEB_AUTHN", Session=session,
        ChallengeResponses={"USERNAME": holder, "CREDENTIAL": json.dumps(passkey.assert_(nonce))},
    )
    tokens = result.get("AuthenticationResult") or {}
    assert tokens.get("AccessToken") and tokens.get("IdToken"), (
        f"the signed assertion issued no tokens: keys {sorted(result)!r}"
    )
    claims = _jwt_claims(tokens["AccessToken"])
    assert (claims.get("username"), claims.get("client_id")) == (holder, client_id), (
        f"access token names user/client {claims.get('username')!r}/{claims.get('client_id')!r}"
    )
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == holder, f"GetUser with the passkey token returned {me['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
