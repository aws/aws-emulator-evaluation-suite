"""web-authn-chosen-at-select-challenge-completes-with-tokens."""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from behavioral_harness import tags

CHECK = "web-authn-chosen-at-select-challenge-completes-with-tokens"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

PASSPHRASE = "Meadow-Signal-66+quartz"
RP_ID = "localhost"
ORIGIN = "https://localhost"


def _b64u(blob):
    return base64.urlsafe_b64encode(blob).decode().rstrip("=")


def _head(kind, size):
    """A CBOR item header: major type ``kind`` with argument ``size``."""
    if size < 24:
        return struct.pack("B", kind << 5 | size)
    if size < 0x100:
        return struct.pack(">BB", kind << 5 | 24, size)
    return struct.pack(">BH", kind << 5 | 25, size)


def _cbor(item):
    """Minimal CBOR for the int, text, bytes and map items a WebAuthn attestation holds."""
    if isinstance(item, int):
        return _head(0, item) if item >= 0 else _head(1, ~item)
    if isinstance(item, bytes):
        return _head(2, len(item)) + item
    if isinstance(item, str):
        return _head(3, len(item.encode())) + item.encode()
    if isinstance(item, dict):
        return _head(5, len(item)) + b"".join(_cbor(k) + _cbor(v) for k, v in item.items())
    raise TypeError(f"no CBOR form for {type(item).__name__}")


def _client_data(kind, challenge):
    return json.dumps({"type": kind, "challenge": challenge, "origin": ORIGIN,
                       "crossOrigin": False}, separators=(",", ":")).encode()


def _drop_pool(idp, pool_id):
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A USER_AUTH sign-in with only a username offers SELECT_CHALLENGE; answering WEB_AUTHN returns
    request options for the registered passkey. An assertion signed by a key the user never
    registered is refused, and one signed by the registered key yields tokens.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pkpick-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _drop_pool(idp, pid))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        WebAuthnConfiguration={"RelyingPartyId": RP_ID, "UserVerification": "preferred"},
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-pkpick-app-"),
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    member = ctx.unique_name("pkpick-member-")
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=member, Password=PASSPHRASE,
                                Permanent=True)
    first = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_AUTH",
        AuthParameters={"USERNAME": member, "PREFERRED_CHALLENGE": "PASSWORD",
                        "PASSWORD": PASSPHRASE},
    )["AuthenticationResult"]["AccessToken"]

    key = ec.generate_private_key(ec.SECP256R1())
    point = key.public_key().public_numbers()
    cred_id = secrets.token_bytes(24)
    rp_hash = hashlib.sha256(RP_ID.encode()).digest()
    cose = _cbor({1: 2, 3: -7, -1: 1, -2: point.x.to_bytes(32, "big"),
                  -3: point.y.to_bytes(32, "big")})
    # flags: user present, user verified, attested credential data included
    reg_data = (rp_hash + bytes([0x45]) + (0).to_bytes(4, "big") + bytes(16)
                + len(cred_id).to_bytes(2, "big") + cred_id + cose)
    creation = idp.start_web_authn_registration(AccessToken=first)["CredentialCreationOptions"]
    idp.complete_web_authn_registration(AccessToken=first, Credential={
        "id": _b64u(cred_id), "rawId": _b64u(cred_id), "type": "public-key",
        "authenticatorAttachment": "cross-platform", "clientExtensionResults": {},
        "response": {
            "clientDataJSON": _b64u(_client_data("webauthn.create", creation["challenge"])),
            "attestationObject": _b64u(_cbor({"fmt": "none", "attStmt": {},
                                              "authData": reg_data})),
            "transports": ["usb"],
        },
    })

    def web_authn_step():
        opened = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_AUTH",
                                   AuthParameters={"USERNAME": member})
        assert opened.get("ChallengeName") == "SELECT_CHALLENGE", (
            f"a username-only USER_AUTH request opened {opened.get('ChallengeName')!r}"
        )
        offered = set(opened.get("AvailableChallenges", []))
        assert {"WEB_AUTHN", "PASSWORD"} <= offered, f"SELECT_CHALLENGE offered {sorted(offered)!r}"
        picked = idp.respond_to_auth_challenge(
            ClientId=client_id, ChallengeName="SELECT_CHALLENGE", Session=opened["Session"],
            ChallengeResponses={"USERNAME": member, "ANSWER": "WEB_AUTHN"},
        )
        assert picked.get("ChallengeName") == "WEB_AUTHN", (
            f"answering WEB_AUTHN at SELECT_CHALLENGE led to {picked.get('ChallengeName')!r}"
        )
        assert "AuthenticationResult" not in picked, "tokens were issued before any assertion"
        return picked, json.loads(picked["ChallengeParameters"]["CREDENTIAL_REQUEST_OPTIONS"])

    def answer(picked, request, signer):
        # flags: user present, user verified; the counter moves past the registration's 0
        auth_data = rp_hash + bytes([0x05]) + (1).to_bytes(4, "big")
        client_json = _client_data("webauthn.get", request["challenge"])
        signature = signer.sign(auth_data + hashlib.sha256(client_json).digest(),
                                ec.ECDSA(hashes.SHA256()))
        return idp.respond_to_auth_challenge(
            ClientId=client_id, ChallengeName="WEB_AUTHN", Session=picked["Session"],
            ChallengeResponses={"USERNAME": member, "CREDENTIAL": json.dumps({
                "id": _b64u(cred_id), "rawId": _b64u(cred_id), "type": "public-key",
                "clientExtensionResults": {},
                "response": {"clientDataJSON": _b64u(client_json),
                             "authenticatorData": _b64u(auth_data),
                             "signature": _b64u(signature)},
            })},
        )

    picked, request = web_authn_step()
    allowed = {c["id"] for c in request.get("allowCredentials", [])}
    assert _b64u(cred_id) in allowed, (
        f"the request options allow {len(allowed)} credential(s), none the registered one"
    )
    listed = [c["CredentialId"] for c in
              idp.list_web_authn_credentials(AccessToken=first)["Credentials"]]
    assert listed == [_b64u(cred_id)], (
        f"the user lists {len(listed)} passkey(s); expected only the one registered"
    )

    stranger = ec.generate_private_key(ec.SECP256R1())
    try:
        forged = answer(picked, request, stranger)
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(
            f"an assertion signed by an unregistered key was accepted: {sorted(forged)!r}"
        )
    assert refusal == ("NotAuthorizedException", "Invalid credential"), (
        f"an assertion signed by an unregistered key answered {refusal!r}"
    )
    kept = [c["CredentialId"] for c in
            idp.list_web_authn_credentials(AccessToken=first)["Credentials"]]
    assert kept == [_b64u(cred_id)], (
        f"after the refused assertion the user lists {len(kept)} passkey(s)"
    )

    done = answer(*web_authn_step(), key)
    tokens = done.get("AuthenticationResult") or {}
    assert {"AccessToken", "IdToken", "RefreshToken"} <= set(tokens), (
        f"the signed passkey assertion returned token fields {sorted(tokens)!r}"
    )
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == member, "the passkey sign-in token resolves to a different user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
