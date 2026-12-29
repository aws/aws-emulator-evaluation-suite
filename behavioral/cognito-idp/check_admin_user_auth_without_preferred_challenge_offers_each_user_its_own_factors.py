"""admin-user-auth-without-preferred-challenge-offers-each-user-its-own-factors."""
from __future__ import annotations

import base64
import hashlib
import json
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-user-auth-without-preferred-challenge-offers-each-user-its-own-factors"
GROUP = "choice-based-sign-in"
SERVICES = ["cognito-idp"]

_SECRET = "Vz4#nTq8!hLp2wXe"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _cbor_head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([(major << 5) | value])
    if value < 0x100:
        return bytes([(major << 5) | 24, value])
    if value < 0x10000:
        return bytes([(major << 5) | 25]) + value.to_bytes(2, "big")
    return bytes([(major << 5) | 26]) + value.to_bytes(4, "big")


def _cbor(item) -> bytes:
    """Encode the CBOR subset an attestation object needs: ints, bytes, text and maps."""
    if isinstance(item, int):
        return _cbor_head(0, item) if item >= 0 else _cbor_head(1, -1 - item)
    if isinstance(item, bytes):
        return _cbor_head(2, len(item)) + item
    if isinstance(item, str):
        data = item.encode("utf-8")
        return _cbor_head(3, len(data)) + data
    if isinstance(item, dict):
        out = _cbor_head(5, len(item))
        for key, val in item.items():
            out += _cbor(key) + _cbor(val)
        return out
    raise TypeError(f"no CBOR encoding for {type(item).__name__}")


def _registration_response(options: dict, rp_id: str, cred_id: bytes) -> dict:
    """A RegistrationResponseJSON from a fresh P-256 key with 'none' attestation."""
    from cryptography.hazmat.primitives.asymmetric import ec

    point = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    cose_key = {1: 2, 3: -7, -1: 1, -2: point.x.to_bytes(32, "big"), -3: point.y.to_bytes(32, "big")}
    auth_data = (
        hashlib.sha256(rp_id.encode()).digest()
        + bytes([0x45])  # user present, user verified, attested credential data
        + (0).to_bytes(4, "big")
        + bytes(16)
        + len(cred_id).to_bytes(2, "big")
        + cred_id
        + _cbor(cose_key)
    )
    client_data = json.dumps({
        "type": "webauthn.create",
        "challenge": options["challenge"],
        "origin": f"https://{rp_id}",
        "crossOrigin": False,
    }, separators=(",", ":")).encode()
    attestation = _cbor({"fmt": "none", "attStmt": {}, "authData": auth_data})
    return {
        "id": _b64url(cred_id),
        "rawId": _b64url(cred_id),
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "clientExtensionResults": {},
        "response": {
            "clientDataJSON": _b64url(client_data),
            "attestationObject": _b64url(attestation),
            "transports": ["internal"],
        },
    }


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """AdminInitiateAuth USER_AUTH with no PREFERRED_CHALLENGE answers SELECT_CHALLENGE listing each
    user's own eligible factors: WEB_AUTHN only for the user holding a passkey. Choosing PASSWORD
    on that session, or naming it as PREFERRED_CHALLENGE, issues the user's tokens.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-choice-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))

    prefix = ctx.unique_name("sim2real-choice-").lower().replace("_", "-").strip("-")[:60]
    idp.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id)
    ctx.on_cleanup(_teardown(
        lambda d=prefix, p=pool_id: idp.delete_user_pool_domain(Domain=d, UserPoolId=p),
        "ResourceNotFoundException"))
    rp_id = f"{prefix}.auth.{ctx.region}.amazoncognito.com"
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        WebAuthnConfiguration={"RelyingPartyId": rp_id, "UserVerification": "preferred"},
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-choice-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_USER_AUTH",
                           "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda p=pool_id, c=client_id: idp.delete_user_pool_client(UserPoolId=p, ClientId=c),
        "ResourceNotFoundException"))

    holder, other = (ctx.unique_name("sim2real-choice-key-"), ctx.unique_name("sim2real-choice-pw-"))
    for name in (holder, other):
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        ctx.on_cleanup(_teardown(
            lambda p=pool_id, u=name: idp.admin_delete_user(UserPoolId=p, Username=u),
            "UserNotFoundException", "ResourceNotFoundException"))
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=_SECRET,
                                    Permanent=True)

    access = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": holder, "PASSWORD": _SECRET},
    )["AuthenticationResult"]["AccessToken"]
    options = idp.start_web_authn_registration(AccessToken=access)["CredentialCreationOptions"]
    idp.complete_web_authn_registration(
        AccessToken=access, Credential=_registration_response(options, rp_id, secrets.token_bytes(32)))

    def offered(name: str) -> dict:
        resp = idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="USER_AUTH",
            AuthParameters={"USERNAME": name},
        )
        assert resp.get("ChallengeName") == "SELECT_CHALLENGE", (
            f"USER_AUTH without PREFERRED_CHALLENGE answered challenge {resp.get('ChallengeName')!r} "
            f"and tokens {'AuthenticationResult' in resp!r}, expected SELECT_CHALLENGE"
        )
        assert "AuthenticationResult" not in resp, "SELECT_CHALLENGE came with tokens"
        return resp

    holder_choice = offered(holder)
    other_choice = offered(other)
    holder_set = set(holder_choice["AvailableChallenges"])
    other_set = set(other_choice["AvailableChallenges"])
    assert "PASSWORD" in other_set and "WEB_AUTHN" not in other_set, (
        f"a user with a password and no passkey was offered {sorted(other_set)!r}"
    )
    assert holder_set - other_set == {"WEB_AUTHN"} and other_set <= holder_set, (
        f"the passkey holder should be offered exactly the other user's factors plus WEB_AUTHN: "
        f"holder={sorted(holder_set)!r} other={sorted(other_set)!r}"
    )

    picked = idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="SELECT_CHALLENGE",
        Session=holder_choice["Session"],
        ChallengeResponses={"USERNAME": holder, "ANSWER": "PASSWORD", "PASSWORD": _SECRET},
    )
    assert "ChallengeName" not in picked, (
        f"the PASSWORD answer led to another challenge {picked.get('ChallengeName')!r}"
    )
    who = idp.get_user(AccessToken=picked["AuthenticationResult"]["AccessToken"])["Username"]
    assert who == holder, f"the PASSWORD answer issued a token for {who!r}, expected {holder!r}"

    direct = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="USER_AUTH",
        AuthParameters={"USERNAME": other, "PREFERRED_CHALLENGE": "PASSWORD", "PASSWORD": _SECRET},
    )
    assert "ChallengeName" not in direct and "AvailableChallenges" not in direct, (
        f"a preferred PASSWORD sign-in answered challenge {direct.get('ChallengeName')!r} with "
        f"choices {direct.get('AvailableChallenges')!r}, expected tokens directly"
    )
    who = idp.get_user(AccessToken=direct["AuthenticationResult"]["AccessToken"])["Username"]
    assert who == other, f"the preferred PASSWORD sign-in issued a token for {who!r}, expected {other!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
