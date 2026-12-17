"""password-verifier-answer-after-the-user-is-disabled-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "password-verifier-answer-after-the-user-is-disabled-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

# The 3072-bit group prime and generator 2 that user pool SRP uses.
_N_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33"
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2"
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"
)
_G = 2
_PASSWORD = "Verifier-Path-58"
_DISABLED = ("NotAuthorizedException", "User is disabled.")


def _hexpad(value: int) -> str:
    """Hex of ``value`` with a leading zero byte whenever the top bit is set."""
    text = format(value, "x")
    if len(text) % 2:
        text = "0" + text
    return "00" + text if text[0] in "89abcdef" else text


def _digest_int(*parts: bytes) -> int:
    return int(hashlib.sha256(b"".join(parts)).hexdigest(), 16)


def _srp_answer(params: dict, pool_id: str, password: str, a: int) -> dict:
    """The PASSWORD_VERIFIER responses for the challenge ``params``, derived from ``password``."""
    big_n = int(_N_HEX, 16)
    big_a = pow(_G, a, big_n)
    big_b = int(params["SRP_B"], 16)
    k = _digest_int(bytes.fromhex(_hexpad(big_n) + _hexpad(_G)))
    u = _digest_int(bytes.fromhex(_hexpad(big_a) + _hexpad(big_b)))
    pool_label = pool_id.split("_", 1)[1]
    user_id = params["USER_ID_FOR_SRP"]
    inner = hashlib.sha256(f"{pool_label}{user_id}:{password}".encode()).digest()
    x = _digest_int(bytes.fromhex(_hexpad(int(params["SALT"], 16))), inner)
    s = pow((big_b - k * pow(_G, x, big_n)) % big_n, a + u * x, big_n)
    prk = hmac.new(bytes.fromhex(_hexpad(u)), bytes.fromhex(_hexpad(s)), hashlib.sha256).digest()
    key = hmac.new(prk, b"Caldera Derived Key\x01", hashlib.sha256).digest()[:16]
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%a %b ") + str(now.day) + now.strftime(" %H:%M:%S UTC %Y")
    message = (pool_label + user_id).encode() + base64.b64decode(params["SECRET_BLOCK"]) + stamp.encode()
    signature = base64.b64encode(hmac.new(key, message, hashlib.sha256).digest()).decode()
    return {
        "USERNAME": user_id,
        "PASSWORD_CLAIM_SECRET_BLOCK": params["SECRET_BLOCK"],
        "PASSWORD_CLAIM_SIGNATURE": signature,
        "TIMESTAMP": stamp,
    }


def _gone(undo, *codes: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming its keys."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(out)!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A correct PASSWORD_VERIFIER answer is refused when the user was disabled after the
    challenge was issued; once re-enabled, the same SRP sign-in issues tokens again.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-srpoff-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-srpoff-app", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    user = ctx.unique_name("srp-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_gone(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_PASSWORD, Permanent=True)

    def challenge() -> tuple[dict, int]:
        a = secrets.randbelow(int(_N_HEX, 16) - 2) + 1
        started = idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_SRP_AUTH",
            AuthParameters={"USERNAME": user, "SRP_A": format(pow(_G, a, int(_N_HEX, 16)), "x")},
        )
        assert started.get("ChallengeName") == "PASSWORD_VERIFIER", (
            f"USER_SRP_AUTH answered challenge {started.get('ChallengeName')!r}"
        )
        return started, a

    def respond(started: dict, a: int) -> dict:
        # The SRP challenge state travels in SECRET_BLOCK; a Session is echoed only when issued.
        carried = {"Session": started["Session"]} if "Session" in started else {}
        return idp.respond_to_auth_challenge(
            ClientId=client_id, ChallengeName="PASSWORD_VERIFIER", **carried,
            ChallengeResponses=_srp_answer(started["ChallengeParameters"], pool_id, _PASSWORD, a),
        )

    def signed_in_as(result: dict) -> str:
        tokens = result.get("AuthenticationResult") or {}
        assert "AccessToken" in tokens, f"the SRP answer returned {sorted(result)!r}, not tokens"
        return idp.get_user(AccessToken=tokens["AccessToken"])["Username"]

    who = signed_in_as(respond(*challenge()))
    assert who == user, f"the control sign-in resolved to {who!r}, not the user"

    pending = challenge()
    idp.admin_disable_user(UserPoolId=pool_id, Username=user)
    got = _refused(lambda: respond(*pending))
    assert got == _DISABLED, f"answering after the disable gave {got!r}, expected {_DISABLED!r}"
    enabled = idp.admin_get_user(UserPoolId=pool_id, Username=user)["Enabled"]
    assert enabled is False, f"after the refusal AdminGetUser reports Enabled={enabled!r}"

    idp.admin_enable_user(UserPoolId=pool_id, Username=user)
    who = signed_in_as(respond(*challenge()))
    assert who == user, f"after re-enabling, the SRP sign-in resolved to {who!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
