"""select-challenge-password-srp-answer-rejected-after-client-drops-user-auth."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "select-challenge-password-srp-answer-rejected-after-client-drops-user-auth"
GROUP = "authentication"
SERVICES = ["cognito-idp"]

# RFC 5054 3072-bit group, the one user pool SRP uses with generator 2.
_PRIME = int(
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
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
    16,
)
_G = 2
_WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_POOL_ID = re.compile(r"^[\w-]+_[0-9a-zA-Z]+$")
_CLIENT_ID = re.compile(r"^[\w+]{1,128}$")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_PASSWORD = "Sim2real-Choice-Flow-58"
_CHOICE_FLOWS = ["ALLOW_USER_AUTH", "ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
_CLIENT_FLOWS = ["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


def _two_complement_bytes(n: int) -> bytes:
    """Big-endian bytes of ``n``, prefixed with a zero byte when its high bit is set."""
    raw = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    return b"\x00" + raw if raw[0] & 0x80 else raw


def _digest_int(*parts: bytes) -> int:
    return int.from_bytes(hashlib.sha256(b"".join(parts)).digest(), "big")


def _ephemeral() -> tuple[int, int]:
    """A random private exponent and the public value A = g^a mod N."""
    a = secrets.randbelow(_PRIME - 3) + 2
    return a, pow(_G, a, _PRIME)


def _claim(pool_id: str, params: dict, a: int, big_a: int, password: str) -> dict:
    """PASSWORD_VERIFIER responses proving knowledge of ``password`` for the challenged user."""
    pool_suffix = pool_id.split("_", 1)[1]
    user_id = params["USER_ID_FOR_SRP"]
    big_b = int(params["SRP_B"], 16)
    k = _digest_int(_two_complement_bytes(_PRIME), _two_complement_bytes(_G))
    u = _digest_int(_two_complement_bytes(big_a), _two_complement_bytes(big_b))
    identity = hashlib.sha256(f"{pool_suffix}{user_id}:{password}".encode()).digest()
    x = _digest_int(_two_complement_bytes(int(params["SALT"], 16)), identity)
    shared = pow(big_b - k * pow(_G, x, _PRIME), a + u * x, _PRIME)
    prk = hmac.new(_two_complement_bytes(u), _two_complement_bytes(shared), hashlib.sha256).digest()
    key = hmac.new(prk, b"Caldera Derived Key\x01", hashlib.sha256).digest()[:16]
    now = time.gmtime()
    stamp = (f"{_WEEKDAYS[now.tm_wday]} {_MONTHS[now.tm_mon - 1]} {now.tm_mday} "
             f"{now.tm_hour:02d}:{now.tm_min:02d}:{now.tm_sec:02d} UTC {now.tm_year}")
    message = (pool_suffix.encode() + user_id.encode()
               + base64.b64decode(params["SECRET_BLOCK"]) + stamp.encode())
    signature = base64.b64encode(hmac.new(key, message, hashlib.sha256).digest()).decode()
    return {
        "USERNAME": user_id,
        "TIMESTAMP": stamp,
        "PASSWORD_CLAIM_SECRET_BLOCK": params["SECRET_BLOCK"],
        "PASSWORD_CLAIM_SIGNATURE": signature,
    }


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a response with keys {sorted(result)!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _selection_session(idp, client_id: str, username: str) -> str:
    """USER_AUTH with only USERNAME; asserts the SELECT_CHALLENGE choices, returns its Session."""
    first = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_AUTH",
                              AuthParameters={"USERNAME": username})
    assert first.get("ChallengeName") == "SELECT_CHALLENGE", (
        f"USER_AUTH with only USERNAME answered {first.get('ChallengeName')!r}, not SELECT_CHALLENGE"
    )
    offered = set(first.get("AvailableChallenges", []))
    assert offered == {"PASSWORD", "PASSWORD_SRP"}, f"SELECT_CHALLENGE offered {sorted(offered)!r}"
    return first["Session"]


def _choose_srp(idp, client_id: str, username: str, session: str, big_a: int) -> dict:
    return idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="SELECT_CHALLENGE", Session=session,
        ChallengeResponses={"USERNAME": username, "ANSWER": "PASSWORD_SRP",
                            "SRP_A": format(big_a, "x")},
    )


def _finish(idp, pool_id: str, client_id: str, username: str, step: dict, a: int,
            big_a: int, session: dict) -> str:
    """Answer a PASSWORD_VERIFIER step with the right password; returns the access token.

    ``session`` holds the step's Session for the choice flow; USER_SRP_AUTH answers without one.
    """
    assert step.get("ChallengeName") == "PASSWORD_VERIFIER", (
        f"the SRP step is {step.get('ChallengeName')!r}, not PASSWORD_VERIFIER"
    )
    params = step["ChallengeParameters"]
    assert params.get("USER_ID_FOR_SRP") == username, "PASSWORD_VERIFIER names a different user"
    assert _HEX.match(params.get("SRP_B", "")), "SRP_B is not hexadecimal"
    assert int(params["SRP_B"], 16) % _PRIME != 0, "SRP_B is zero modulo N"
    done = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="PASSWORD_VERIFIER",
        ChallengeResponses=_claim(pool_id, params, a, big_a, _PASSWORD), **session,
    )
    tokens = done.get("AuthenticationResult") or {}
    assert {"AccessToken", "IdToken", "RefreshToken"} <= set(tokens), (
        f"PASSWORD_VERIFIER returned {sorted(done)!r} with tokens {sorted(tokens)!r}"
    )
    return tokens["AccessToken"]


def _set_flows(idp, pool_id: str, client_id: str, flows: list) -> None:
    idp.update_user_pool_client(UserPoolId=pool_id, ClientId=client_id, ClientName="srp-flows",
                                ExplicitAuthFlows=flows)
    now = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)
    listed = set(now["UserPoolClient"].get("ExplicitAuthFlows", []))
    assert listed == set(flows), f"the client lists flows {sorted(listed)!r}, want {sorted(flows)!r}"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A SELECT_CHALLENGE session opened while the client allowed USER_AUTH refuses the PASSWORD_SRP
    answer once the client drops ALLOW_USER_AUTH; USER_SRP_AUTH still signs in, and the choice
    flow completes again after ALLOW_USER_AUTH is restored.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    Reference: https://docs.aws.amazon.com/cognito/latest/APIReference/API_UpdateUserPoolClient.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-srpflow-"),
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        UserPoolTags={"sim2real": "select-challenge-flow-dropped"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    assert _POOL_ID.match(pool_id), "the user pool id does not have the <region>_<id> form"

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="srp-flows", ExplicitAuthFlows=_CHOICE_FLOWS,
    )["UserPoolClient"]["ClientId"]
    assert _CLIENT_ID.match(client_id), "the app client id is outside the modelled pattern"

    username = "srp-flow-member"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)

    a, big_a = _ephemeral()
    step = _choose_srp(idp, client_id, username, _selection_session(idp, client_id, username), big_a)
    token = _finish(idp, pool_id, client_id, username, step, a, big_a, {"Session": step["Session"]})
    assert idp.get_user(AccessToken=token)["Username"] == username, "control token names another user"

    session = _selection_session(idp, client_id, username)
    _set_flows(idp, pool_id, client_id, _CLIENT_FLOWS)
    a, big_a = _ephemeral()
    got = _refusal(lambda: _choose_srp(idp, client_id, username, session, big_a))
    want = ("InvalidParameterException",
            "The SELECT_CHALLENGE challenge can only be used with the USER_AUTH AuthFlow.")
    assert got == want, f"PASSWORD_SRP answered after ALLOW_USER_AUTH was dropped: {got!r}"

    a, big_a = _ephemeral()
    step = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_SRP_AUTH",
                             AuthParameters={"USERNAME": username, "SRP_A": format(big_a, "x")})
    token = _finish(idp, pool_id, client_id, username, step, a, big_a, {})
    assert idp.get_user(AccessToken=token)["Username"] == username, "USER_SRP_AUTH token names another user"

    _set_flows(idp, pool_id, client_id, _CHOICE_FLOWS)
    a, big_a = _ephemeral()
    step = _choose_srp(idp, client_id, username, _selection_session(idp, client_id, username), big_a)
    token = _finish(idp, pool_id, client_id, username, step, a, big_a, {"Session": step["Session"]})
    me = idp.get_user(AccessToken=token)
    assert me["Username"] == username, f"the restored choice flow token reads as {me['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
