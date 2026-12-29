"""user-auth-preferred-challenge-missing-its-parameter-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-auth-preferred-challenge-missing-its-parameter-rejected"
GROUP = "authentication"
SERVICES = ["cognito-idp"]

# RFC 3526 group 15 (3072-bit MODP), the SRP group of user pools; the generator is 2.
_PRIME = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
    16,
)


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


def _denial(call) -> tuple[str, str]:
    """``(code, message)`` of the refused ``call``; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {sorted(answer)!r}")


def _bytes(n: int) -> bytes:
    """Unsigned big-endian bytes of ``n``, with a zero byte in front when the top bit is set."""
    raw = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    return b"\x00" + raw if raw[0] & 0x80 else raw


def _h(*parts: bytes) -> int:
    return int.from_bytes(hashlib.sha256(b"".join(parts)).digest(), "big")


def _verifier_answer(pool_id: str, a: int, params: dict, password: str) -> dict:
    """PASSWORD_VERIFIER responses for client secret ``a`` and the server's SRP parameters."""
    realm = pool_id.partition("_")[2]
    who = params["USER_ID_FOR_SRP"]
    big_a, big_b = pow(2, a, _PRIME), int(params["SRP_B"], 16)
    k = _h(_bytes(_PRIME), b"\x02")
    u = _h(_bytes(big_a), _bytes(big_b))
    x = _h(_bytes(int(params["SALT"], 16)), hashlib.sha256(f"{realm}{who}:{password}".encode()).digest())
    shared_secret = pow((big_b - k * pow(2, x, _PRIME)) % _PRIME, a + u * x, _PRIME)
    extract = hmac.digest(_bytes(u), _bytes(shared_secret), "sha256")
    key = hmac.digest(extract, b"Caldera Derived Key" + bytes([1]), "sha256")[:16]
    now = datetime.now(timezone.utc)
    stamp = f"{now:%a %b} {now.day} {now:%H:%M:%S} UTC {now.year}"
    proof = hmac.digest(key, b"".join((
        realm.encode(), who.encode(), base64.b64decode(params["SECRET_BLOCK"]), stamp.encode(),
    )), "sha256")
    return {
        "USERNAME": who,
        "TIMESTAMP": stamp,
        "PASSWORD_CLAIM_SECRET_BLOCK": params["SECRET_BLOCK"],
        "PASSWORD_CLAIM_SIGNATURE": base64.b64encode(proof).decode(),
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """USER_AUTH preferring PASSWORD_SRP without SRP_A, or PASSWORD without PASSWORD, is refused with
    InvalidParameterException naming the missing parameter; each request carrying it signs in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pref-param-"),
        UserPoolTags={"sim2real": "user-auth-preferred-challenge-parameter"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert pool_id.startswith(f"{ctx.region}_"), f"pool id {pool_id!r} does not carry the region prefix"
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="choice-app", ExplicitAuthFlows=["ALLOW_USER_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), f"client id {client_id!r} is off the model pattern"

    name = ctx.unique_name("sim2real-pref-user-").lower()
    password = "Ch4@" + secrets.token_hex(10)
    idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=password, Permanent=True)

    def prefer(challenge: str, **extra: str) -> dict:
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_AUTH",
            AuthParameters={"USERNAME": name, "PREFERRED_CHALLENGE": challenge, **extra},
        )

    got = _denial(lambda: prefer("PASSWORD_SRP"))
    assert got == ("InvalidParameterException", "Missing required parameter SRP_A"), (
        f"preferring PASSWORD_SRP without SRP_A returned {got!r}"
    )
    got = _denial(lambda: prefer("PASSWORD"))
    assert got == ("InvalidParameterException", "Missing required parameter PASSWORD"), (
        f"preferring PASSWORD without PASSWORD returned {got!r}"
    )

    direct = prefer("PASSWORD", PASSWORD=password).get("AuthenticationResult") or {}
    assert direct.get("AccessToken"), f"preferring PASSWORD with the password issued no token: {sorted(direct)!r}"
    assert idp.get_user(AccessToken=direct["AccessToken"])["Username"] == name, "PASSWORD token names another user"

    a = secrets.randbelow(_PRIME - 3) + 2
    verifier = prefer("PASSWORD_SRP", SRP_A=format(pow(2, a, _PRIME), "x"))
    assert verifier.get("ChallengeName") == "PASSWORD_VERIFIER", (
        f"preferring PASSWORD_SRP with SRP_A returned {verifier.get('ChallengeName')!r}"
    )
    session = verifier.get("Session")
    assert isinstance(session, str) and 20 <= len(session) <= 4096, (
        f"PASSWORD_VERIFIER session is not a 20-4096 character string: {type(session).__name__}"
    )
    done = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="PASSWORD_VERIFIER", Session=session,
        ChallengeResponses=_verifier_answer(pool_id, a, verifier["ChallengeParameters"], password),
    ).get("AuthenticationResult") or {}
    assert done.get("AccessToken"), f"the PASSWORD_SRP answer issued no token: {sorted(done)!r}"
    who = idp.get_user(AccessToken=done["AccessToken"])["Username"]
    assert who == name, f"GetUser with the PASSWORD_SRP token returned {who!r}, expected {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
