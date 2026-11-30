"""webauthn-assertion-from-unregistered-key-rejected."""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "webauthn-assertion-from-unregistered-key-rejected"
GROUP = "authentication"
SERVICES = ["cognito-idp"]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A WEB_AUTHN challenge answered with a valid-shaped assertion signed by a key other than the
    registered passkey is refused; the registered key then completes the challenge with tokens.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-authentication-flow-methods.html
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pkforge-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]}},
        UserPoolTags={"sim2real": "passkey-forgery"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_absent_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    prefix = "sim2real-pk-" + hashlib.sha256(ctx.unique_name("p").encode()).hexdigest()[:12]
    idp.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id)
    ctx.on_cleanup(lambda: _drop_domain(ctx, idp, prefix, pool_id))

    rp_id = f"{prefix}.auth.{ctx.region}.amazoncognito.com"
    origin = f"https://{rp_id}"
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        WebAuthnConfiguration={"RelyingPartyId": rp_id, "UserVerification": "preferred"},
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-pkforge-c-"),
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("sim2real-pkforge-u-").lower()
    password = "Kd4%" + hashlib.sha256(username.encode()).hexdigest()[:12] + "Wm"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _absent_ok(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)

    signed_in = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_AUTH",
        AuthParameters={"USERNAME": username, "PREFERRED_CHALLENGE": "PASSWORD", "PASSWORD": password},
    )
    access = signed_in["AuthenticationResult"]["AccessToken"]

    # Register a P-256 passkey with "none" attestation.
    passkey = ec.generate_private_key(ec.SECP256R1())
    cred_id = hashlib.sha256(("cred:" + username).encode()).digest()
    cred_b64 = _b64u(cred_id)
    creation = idp.start_web_authn_registration(AccessToken=access)["CredentialCreationOptions"]
    assert creation["rp"]["id"] == rp_id, f"creation options rp.id {creation['rp']['id']!r}, want {rp_id!r}"
    pub = passkey.public_key().public_numbers()
    cose = _cbor({1: 2, 3: -7, -1: 1, -2: pub.x.to_bytes(32, "big"), -3: pub.y.to_bytes(32, "big")})
    reg_auth_data = (
        hashlib.sha256(rp_id.encode()).digest()
        + bytes([0x45])  # user present, user verified, attested credential data
        + struct.pack(">I", 0)
        + bytes(16)
        + struct.pack(">H", len(cred_id))
        + cred_id
        + cose
    )
    reg_client = json.dumps(
        {"type": "webauthn.create", "challenge": creation["challenge"], "origin": origin}
    ).encode()
    idp.complete_web_authn_registration(
        AccessToken=access,
        Credential={
            "id": cred_b64,
            "rawId": cred_b64,
            "type": "public-key",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": _b64u(reg_client),
                "attestationObject": _b64u(_cbor({"fmt": "none", "attStmt": {}, "authData": reg_auth_data})),
                "transports": ["internal"],
            },
        },
    )
    listed = [c["CredentialId"] for c in idp.list_web_authn_credentials(AccessToken=access)["Credentials"]]
    assert listed == [cred_b64], f"registered credentials {listed!r}, want only {cred_b64!r}"

    def _challenge() -> dict:
        resp = idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_AUTH",
            AuthParameters={"USERNAME": username, "PREFERRED_CHALLENGE": "WEB_AUTHN"},
        )
        assert resp.get("ChallengeName") == "WEB_AUTHN", f"challenge {resp.get('ChallengeName')!r}, want WEB_AUTHN"
        opts = json.loads(resp["ChallengeParameters"]["CREDENTIAL_REQUEST_OPTIONS"])
        allowed = [c["id"] for c in opts.get("allowCredentials") or []]
        assert cred_b64 in allowed, f"allowCredentials {allowed!r} lacks the registered {cred_b64!r}"
        return {"session": resp["Session"], "challenge": opts["challenge"]}

    def _answer(step: dict, signer, counter: int) -> dict:
        auth_data = hashlib.sha256(rp_id.encode()).digest() + bytes([0x05]) + struct.pack(">I", counter)
        client_data = json.dumps(
            {"type": "webauthn.get", "challenge": step["challenge"], "origin": origin}
        ).encode()
        sig = signer.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        assertion = {
            "id": cred_b64,
            "rawId": cred_b64,
            "type": "public-key",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": _b64u(client_data),
                "authenticatorData": _b64u(auth_data),
                "signature": _b64u(sig),
            },
        }
        return idp.respond_to_auth_challenge(
            ClientId=client_id,
            ChallengeName="WEB_AUTHN",
            Session=step["session"],
            ChallengeResponses={"USERNAME": username, "CREDENTIAL": json.dumps(assertion)},
        )

    # Same credential id and challenge, signed by a key the user never registered.
    impostor = ec.generate_private_key(ec.SECP256R1())
    got = _refused(lambda: _answer(_challenge(), impostor, 1))
    want = ("NotAuthorizedException", "Invalid credential")
    assert got == want, f"assertion signed by an unregistered key: {got!r}, want {want!r}"

    # The registered passkey on a fresh challenge signs the user in.
    done = _answer(_challenge(), passkey, 2)
    tokens = done.get("AuthenticationResult") or {}
    assert tokens.get("AccessToken") and tokens.get("IdToken"), (
        f"WEB_AUTHN answer from the registered key returned keys {sorted(done)!r}"
    )
    who = idp.get_user(AccessToken=tokens["AccessToken"])["Username"]
    assert who == username, f"GetUser with the passkey-issued token named {who!r}, want {username!r}"
    claims = json.loads(_unb64u(tokens["IdToken"].split(".")[1]))
    assert claims.get("cognito:username") == username, (
        f"ID token cognito:username {claims.get('cognito:username')!r}, want {username!r}"
    )


def _absent_ok(undo, *not_found: str):
    """Cleanup that returns only on the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _run


def _drop_domain(ctx, idp, prefix: str, pool_id: str) -> None:
    """Delete the prefix domain and wait until it no longer describes, so the pool can go."""
    try:
        idp.delete_user_pool_domain(Domain=prefix, UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + max(5.0, min(30.0, _time_left(ctx) - 10.0))
    while True:
        desc = idp.describe_user_pool_domain(Domain=prefix).get("DomainDescription") or {}
        if not desc.get("UserPoolId"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"domain still describes with status {desc.get('Status')!r}")
        time.sleep(2)


class _Accepted(AssertionError):
    """A call expected to be refused succeeded."""


def _refused(call) -> tuple[str, str]:
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise _Accepted(f"expected a refusal, got response keys {sorted(resp)!r}")


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _cbor_head(major: int, length: int) -> bytes:
    if length < 24:
        return bytes([major << 5 | length])
    for extra, fmt in ((24, ">B"), (25, ">H"), (26, ">I")):
        if length < 1 << (8 * struct.calcsize(fmt)):
            return bytes([major << 5 | extra]) + struct.pack(fmt, length)
    raise ValueError(f"CBOR length {length} too large")


def _cbor(value) -> bytes:
    """Minimal CBOR encoder for the ints, strings, bytes and maps WebAuthn structures use."""
    if isinstance(value, int):
        return _cbor_head(0, value) if value >= 0 else _cbor_head(1, -1 - value)
    if isinstance(value, bytes):
        return _cbor_head(2, len(value)) + value
    if isinstance(value, str):
        data = value.encode()
        return _cbor_head(3, len(data)) + data
    if isinstance(value, dict):
        return _cbor_head(5, len(value)) + b"".join(_cbor(k) + _cbor(v) for k, v in value.items())
    raise TypeError(f"cannot CBOR-encode {type(value).__name__}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
