"""user-auth-web-authn-on-client-without-allow-user-auth-rejected."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from behavioral_harness import tags

CHECK = "user-auth-web-authn-on-client-without-allow-user-auth-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

RP_ID = "localhost"
ORIGIN = "https://localhost"
CHOICE_FLOWS = ["ALLOW_USER_AUTH", "ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
PASSWORD_ONLY_FLOWS = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _cbor_head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    if n < 0x100:
        return bytes([major << 5 | 24, n])
    return bytes([major << 5 | 25]) + n.to_bytes(2, "big")


def _cbor(value) -> bytes:
    """Minimal CBOR for the attestation object and the COSE public key."""
    if isinstance(value, int):
        return _cbor_head(0, value) if value >= 0 else _cbor_head(1, -1 - value)
    if isinstance(value, bytes):
        return _cbor_head(2, len(value)) + value
    if isinstance(value, str):
        encoded = value.encode()
        return _cbor_head(3, len(encoded)) + encoded
    if isinstance(value, dict):
        return _cbor_head(5, len(value)) + b"".join(_cbor(k) + _cbor(v) for k, v in value.items())
    raise TypeError(f"no CBOR form for {type(value).__name__}")


def _auth_data(flags: int, attested: bytes = b"") -> bytes:
    # rpIdHash | flags | signCount 0 (an authenticator without a counter) | attested data
    return hashlib.sha256(RP_ID.encode()).digest() + bytes([flags]) + bytes(4) + attested


def _register_passkey(idp, access_token: str):
    """Register a software ES256 passkey for the token's user; returns (credential id, key)."""
    options = idp.start_web_authn_registration(AccessToken=access_token)["CredentialCreationOptions"]
    key = ec.generate_private_key(ec.SECP256R1())
    point = key.public_key().public_numbers()
    cred_id = os.urandom(32)
    cose = _cbor({1: 2, 3: -7, -1: 1, -2: point.x.to_bytes(32, "big"), -3: point.y.to_bytes(32, "big")})
    attested = bytes(16) + len(cred_id).to_bytes(2, "big") + cred_id + cose
    client_data = json.dumps(
        {
            "type": "webauthn.create",
            "challenge": options["challenge"],
            "origin": ORIGIN,
            "crossOrigin": False,
        }
    ).encode()
    attestation = _cbor({"fmt": "none", "attStmt": {}, "authData": _auth_data(0x45, attested)})
    idp.complete_web_authn_registration(
        AccessToken=access_token,
        Credential={
            "id": _b64u(cred_id),
            "rawId": _b64u(cred_id),
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": _b64u(client_data),
                "attestationObject": _b64u(attestation),
                "transports": ["internal"],
            },
        },
    )
    return _b64u(cred_id), key


def _assertion(challenge_resp: dict, cred_id: str, key) -> str:
    """The CREDENTIAL answer to a WEB_AUTHN challenge, signed by ``key``."""
    request = json.loads(challenge_resp["ChallengeParameters"]["CREDENTIAL_REQUEST_OPTIONS"])
    client_data = json.dumps(
        {"type": "webauthn.get", "challenge": request["challenge"], "origin": ORIGIN, "crossOrigin": False}
    ).encode()
    auth_data = _auth_data(0x05)
    signature = key.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
    return json.dumps(
        {
            "id": cred_id,
            "rawId": cred_id,
            "type": "public-key",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": _b64u(client_data),
                "authenticatorData": _b64u(auth_data),
                "signature": _b64u(signature),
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
    """A passkey sign-in through USER_AUTH is refused by an app client lacking ALLOW_USER_AUTH, while
    a sibling client issues the WEB_AUTHN challenge, and adding the flow lets the passkey sign in.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-passkey-flow-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException")
    )
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        WebAuthnConfiguration={"RelyingPartyId": RP_ID, "UserVerification": "preferred"},
    )

    clients = {}
    for label, flows in (("choice", CHOICE_FLOWS), ("password", PASSWORD_ONLY_FLOWS)):
        cid = idp.create_user_pool_client(
            UserPoolId=pool_id,
            ClientName=ctx.unique_name(f"sim2real-{label}-"),
            GenerateSecret=False,
            ExplicitAuthFlows=flows,
        )["UserPoolClient"]["ClientId"]
        ctx.on_cleanup(
            _teardown(
                lambda c=cid: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=c),
                "ResourceNotFoundException",
            )
        )
        clients[label] = cid

    username = ctx.unique_name("sim2real-passkey-user-")
    password = "Aa1!" + secrets.token_urlsafe(18)
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _teardown(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)
    access_token = idp.initiate_auth(
        ClientId=clients["choice"],
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["AccessToken"]
    cred_id, key = _register_passkey(idp, access_token)

    def _prefer_passkey(client_id: str) -> dict:
        return idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_AUTH",
            AuthParameters={"USERNAME": username, "PREFERRED_CHALLENGE": "WEB_AUTHN"},
        )

    control = _prefer_passkey(clients["choice"])
    assert control.get("ChallengeName") == "WEB_AUTHN", (
        f"a client allowing USER_AUTH should issue the WEB_AUTHN challenge, got {control.get('ChallengeName')!r}"
    )
    offered = json.loads(control["ChallengeParameters"]["CREDENTIAL_REQUEST_OPTIONS"])
    offered_ids = [c.get("id") for c in offered.get("allowCredentials", [])]
    assert cred_id in offered_ids, (
        f"the WEB_AUTHN challenge should allow the registered credential; allowCredentials held "
        f"{len(offered_ids)} id(s), none of them the registered one"
    )

    code, message = _refusal(lambda: _prefer_passkey(clients["password"]))
    assert (code, message) == ("InvalidParameterException", "USER_AUTH flow not enabled for this client"), (
        f"USER_AUTH on a client without ALLOW_USER_AUTH: got {code!r} {message!r}"
    )

    flows_now = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=clients["password"])[
        "UserPoolClient"
    ].get("ExplicitAuthFlows", [])
    assert sorted(flows_now) == sorted(PASSWORD_ONLY_FLOWS), (
        f"the refused client's flows should be unchanged, got {flows_now!r}"
    )

    idp.update_user_pool_client(
        UserPoolId=pool_id, ClientId=clients["password"], ExplicitAuthFlows=CHOICE_FLOWS
    )
    restored = _prefer_passkey(clients["password"])
    assert restored.get("ChallengeName") == "WEB_AUTHN", (
        f"after adding ALLOW_USER_AUTH the client should issue WEB_AUTHN, got {restored.get('ChallengeName')!r}"
    )
    done = idp.respond_to_auth_challenge(
        ClientId=clients["password"],
        ChallengeName="WEB_AUTHN",
        Session=restored["Session"],
        ChallengeResponses={"USERNAME": username, "CREDENTIAL": _assertion(restored, cred_id, key)},
    )
    token = (done.get("AuthenticationResult") or {}).get("AccessToken")
    assert token, f"a signed passkey answer should issue tokens, got keys {sorted(done)!r}"
    who = idp.get_user(AccessToken=token)["Username"]
    assert who == username, f"the passkey token should resolve to the signed-in user, got {who!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
