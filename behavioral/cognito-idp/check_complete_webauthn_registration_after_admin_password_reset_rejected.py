"""complete-webauthn-registration-after-admin-password-reset-rejected."""
from __future__ import annotations

import base64
import hashlib
import json
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-webauthn-registration-after-admin-password-reset-rejected"
GROUP = "passkeys"
SERVICES = ["cognito-idp"]

_FIRST_SECRET = "Qz7!long-Passphrase-42"
_SECOND_SECRET = "Rk8?other-Passphrase-57"
_RP_ID = "localhost"
_INBOX = "success@simulator.amazonses.com"

# NIST P-256 domain parameters; the passkey's public key is the point 2G, computed below.
_P = 2**256 - 2**224 + 2**192 + 2**96 - 1
_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def _double(point):
    """Affine doubling on P-256 (a = -3)."""
    x, y = point
    slope = (3 * x * x - 3) * pow(2 * y, -1, _P) % _P
    nx = (slope * slope - 2 * x) % _P
    return nx, (slope * (x - nx) - y) % _P


def _cbor(value) -> bytes:
    """Encode the int, bytes, str and dict values an attestation object needs."""
    def head(major, n):
        if n < 24:
            return bytes([major << 5 | n])
        for extra, width in ((24, 1), (25, 2), (26, 4)):
            if n < 1 << (8 * width):
                return bytes([major << 5 | extra]) + n.to_bytes(width, "big")
        raise ValueError(n)

    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode()
        return head(3, len(raw)) + raw
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(_cbor(k) + _cbor(v) for k, v in value.items())
    raise TypeError(type(value))


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _passkey(options: dict) -> dict:
    """A 'none'-attestation registration response answering ``options``' challenge."""
    rp = options["rp"]["id"]
    client_data = json.dumps(
        {"type": "webauthn.create", "challenge": options["challenge"], "origin": f"https://{rp}",
         "crossOrigin": False},
        separators=(",", ":"),
    ).encode()
    cred_id = secrets.token_bytes(32)
    qx, qy = _double(_G)
    cose = _cbor({1: 2, 3: -7, -1: 1, -2: qx.to_bytes(32, "big"), -3: qy.to_bytes(32, "big")})
    auth_data = (
        hashlib.sha256(rp.encode()).digest()
        + b"\x41"  # user present + attested credential data
        + b"\x00\x00\x00\x00"
        + bytes(16)
        + len(cred_id).to_bytes(2, "big")
        + cred_id
        + cose
    )
    attestation = _cbor({"fmt": "none", "attStmt": {}, "authData": auth_data})
    return {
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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded with {out!r}")


def _gone_ok(fn):
    """Cleanup that tolerates only the pool already being gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _credential_ids(idp, token) -> set:
    found, kwargs = set(), {}
    while True:
        page = idp.list_web_authn_credentials(AccessToken=token, **kwargs)
        found |= {c["CredentialId"] for c in page["Credentials"]}
        if not page.get("NextToken"):
            return found
        kwargs = {"NextToken": page["NextToken"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once an administrator resets a user's password, CompleteWebAuthnRegistration with a token
    issued before the reset is refused with PasswordResetRequiredException and registers nothing;
    after a new password is set, a fresh token registers a passkey again."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-pkreset-"),
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p)))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        WebAuthnConfiguration={"RelyingPartyId": _RP_ID, "UserVerification": "preferred"},
    )
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-behav-pkreset-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    who = ctx.unique_name("sim2real-behav-pkreset-u-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=who, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _INBOX}, {"Name": "email_verified", "Value": "true"}],
    )

    def sign_in(secret):
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": who, "PASSWORD": secret},
        )["AuthenticationResult"]["AccessToken"]

    idp.admin_set_user_password(UserPoolId=pool_id, Username=who, Password=_FIRST_SECRET, Permanent=True)
    early = sign_in(_FIRST_SECRET)

    # Positive control: the same token completes a ceremony before the reset.
    idp.complete_web_authn_registration(
        AccessToken=early,
        Credential=_passkey(idp.start_web_authn_registration(AccessToken=early)["CredentialCreationOptions"]),
    )
    before = _credential_ids(idp, early)
    assert len(before) == 1, f"expected one passkey after the first ceremony, found {len(before)}"
    pending = idp.start_web_authn_registration(AccessToken=early)["CredentialCreationOptions"]

    idp.admin_reset_user_password(UserPoolId=pool_id, Username=who)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=who)["UserStatus"]
    assert status == "RESET_REQUIRED", f"after the admin reset the user is {status!r}"

    got = _refusal(lambda: idp.complete_web_authn_registration(AccessToken=early, Credential=_passkey(pending)))
    assert got == ("PasswordResetRequiredException", "Password reset required for the user"), (
        f"completing a ceremony for a reset user answered {got!r}"
    )

    idp.admin_set_user_password(UserPoolId=pool_id, Username=who, Password=_SECOND_SECRET, Permanent=True)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=who)["UserStatus"]
    assert status == "CONFIRMED", f"after a new permanent password the user is {status!r}"
    late = sign_in(_SECOND_SECRET)
    kept = _credential_ids(idp, late)
    assert kept == before, f"the refused ceremony changed the passkeys: {len(before)} -> {len(kept)}"

    idp.complete_web_authn_registration(
        AccessToken=late,
        Credential=_passkey(idp.start_web_authn_registration(AccessToken=late)["CredentialCreationOptions"]),
    )
    after = _credential_ids(idp, late)
    assert len(after) == 2 and before < after, (
        f"a fresh token should add a second passkey; had {len(before)}, now {len(after)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
