"""complete-webauthn-registration-other-client-token-rejected."""
from __future__ import annotations

import base64
import hashlib
import json
import os

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-webauthn-registration-other-client-token-rejected"
GROUP = "error-semantics"
SERVICES = ["cognito-idp"]

_RP_ID = "localhost"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone(undo, *missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _cbor(item) -> bytes:
    """Canonical-enough CBOR for ints, byte strings, text strings and maps."""

    def head(major: int, length: int) -> bytes:
        if length < 24:
            return bytes([major << 5 | length])
        for extra, width in ((24, 1), (25, 2), (26, 4)):
            if length < 1 << (8 * width):
                return bytes([major << 5 | extra]) + length.to_bytes(width, "big")
        return bytes([major << 5 | 27]) + length.to_bytes(8, "big")

    if isinstance(item, int):
        return head(0, item) if item >= 0 else head(1, -1 - item)
    if isinstance(item, bytes):
        return head(2, len(item)) + item
    if isinstance(item, str):
        data = item.encode()
        return head(3, len(data)) + data
    if isinstance(item, dict):
        return head(5, len(item)) + b"".join(_cbor(k) + _cbor(v) for k, v in item.items())
    raise TypeError(f"no CBOR form for {type(item).__name__}")


def _unpadded(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _passkey_attestation(ec, options: dict) -> tuple[dict, str]:
    """A 'none'-format registration response answering ``options``, and its credential id."""
    rp = options["rp"]["id"]
    point = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    cose = {1: 2, 3: -7, -1: 1, -2: point.x.to_bytes(32, "big"), -3: point.y.to_bytes(32, "big")}
    raw_id = os.urandom(16)
    auth_data = (
        hashlib.sha256(rp.encode()).digest()
        + b"\x45"  # user present, user verified, attested credential data
        + b"\x00\x00\x00\x00"
        + bytes(16)
        + len(raw_id).to_bytes(2, "big")
        + raw_id
        + _cbor(cose)
    )
    client_data = {"type": "webauthn.create", "challenge": options["challenge"],
                   "origin": f"https://{rp}", "crossOrigin": False}
    credential = {
        "id": _unpadded(raw_id),
        "rawId": _unpadded(raw_id),
        "type": "public-key",
        "clientExtensionResults": {},
        "response": {
            "clientDataJSON": _unpadded(json.dumps(client_data).encode()),
            "attestationObject": _unpadded(_cbor({"fmt": "none", "attStmt": {}, "authData": auth_data})),
            "transports": ["internal"],
        },
    }
    return credential, _unpadded(raw_id)


def _credential_ids(idp, token: str) -> list:
    return [c["CredentialId"] for c in idp.list_web_authn_credentials(AccessToken=token)["Credentials"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A passkey registration started with one app client's access token cannot be completed with
    another app client's token for the same user, and registers nothing until the starting client
    completes it.
    """
    from fidelity_tests_runner import RequiredToolMissing

    try:
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError as exc:
        raise RequiredToolMissing(["cryptography"], what="python module") from exc

    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-pkmix-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]}},
        UserPoolTags={"sim2real": "complete-webauthn-registration-other-client-token-rejected"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool), "ResourceNotFoundException"))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool,
        WebAuthnConfiguration={"RelyingPartyId": _RP_ID, "UserVerification": "preferred"},
    )

    flows = ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
    web_app = idp.create_user_pool_client(
        UserPoolId=pool, ClientName="web-app", ExplicitAuthFlows=flows
    )["UserPoolClient"]["ClientId"]
    mobile_app = idp.create_user_pool_client(
        UserPoolId=pool, ClientName="mobile-app", ExplicitAuthFlows=flows
    )["UserPoolClient"]["ClientId"]

    user = "passkey-owner"
    secret = "Pk-" + _unpadded(os.urandom(12)) + "9a!"
    idp.admin_create_user(UserPoolId=pool, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool, Username=user, Password=secret, Permanent=True)

    def sign_in(client_id: str) -> str:
        return idp.admin_initiate_auth(
            UserPoolId=pool, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": secret},
        )["AuthenticationResult"]["AccessToken"]

    web_token = sign_in(web_app)
    mobile_token = sign_in(mobile_app)

    options = idp.start_web_authn_registration(AccessToken=web_token)["CredentialCreationOptions"]
    assert options["rp"]["id"] == _RP_ID, f"registration options named relying party {options['rp']!r}"
    credential, credential_id = _passkey_attestation(ec, options)

    code, message = _refusal(
        lambda: idp.complete_web_authn_registration(AccessToken=mobile_token, Credential=credential)
    )
    assert code == "WebAuthnClientMismatchException", (
        f"completing with the other client's token gave {code!r}: {message!r}"
    )
    assert message == "Challenge is not issued by the same client as the presented access token", (
        f"WebAuthnClientMismatchException carried message {message!r}"
    )
    for label, token in (("starting", web_token), ("other", mobile_token)):
        held = _credential_ids(idp, token)
        assert held == [], f"after the refusal the {label} client's token lists passkeys {held!r}"

    idp.complete_web_authn_registration(AccessToken=web_token, Credential=credential)
    held = _credential_ids(idp, mobile_token)
    assert held == [credential_id], (
        f"after the starting client completed, the user's passkeys were {held!r}, "
        f"expected only the one registered"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
