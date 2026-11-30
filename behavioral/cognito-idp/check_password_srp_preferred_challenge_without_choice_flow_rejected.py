"""password-srp-preferred-challenge-without-choice-flow-rejected."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "password-srp-preferred-challenge-without-choice-flow-rejected"
GROUP = "authentication"
SERVICES = ["cognito-idp"]

# RFC 5054 3072-bit group prime with generator 2, the group user pool SRP is defined over.
_PRIME_HEX = (
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74"
    "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437"
    "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05"
    "98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb"
    "9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b"
    "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718"
    "3995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33"
    "a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7"
    "abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864"
    "d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e2"
    "08e24fa074e5ab3143db5bfce0fd108e4b82d120a93ad2caffffffffffffffff"
)
_N = int(_PRIME_HEX, 16)
_G = 2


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
    """USER_AUTH with PREFERRED_CHALLENGE=PASSWORD_SRP is refused on a client lacking ALLOW_USER_AUTH
    even though it allows USER_SRP_AUTH, and completes to tokens once ALLOW_USER_AUTH is added.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    Reference: https://docs.aws.amazon.com/cognito/latest/APIReference/API_CreateUserPoolClient.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-srpchoice-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        UserPoolTags={"sim2real": "srp-choice"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    srp_only = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-srpchoice-srp-"),
        ExplicitAuthFlows=["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    choice = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-srpchoice-ua-"),
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("sim2real-srpchoice-u-").lower()
    password = "Pq8#" + hashlib.sha256(username.encode()).hexdigest()[:12] + "Zx"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _gone_ok(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )

    # Legal neighbour on the same client: the classic USER_SRP_AUTH flow signs the user in.
    a_secret, a_hex = _client_ephemeral()
    classic = idp.initiate_auth(
        ClientId=srp_only,
        AuthFlow="USER_SRP_AUTH",
        AuthParameters={"USERNAME": username, "SRP_A": a_hex},
    )
    _sign_in_with_verifier(idp, srp_only, pool_id, password, classic, a_secret, a_hex, username)

    # The one thing missing on this client is ALLOW_USER_AUTH: the choice-based request is refused.
    b_secret, b_hex = _client_ephemeral()

    def _choice_srp(client_id: str, srp_a: str) -> dict:
        return idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_AUTH",
            AuthParameters={
                "USERNAME": username,
                "PREFERRED_CHALLENGE": "PASSWORD_SRP",
                "SRP_A": srp_a,
            },
        )

    got = _refusal(lambda: _choice_srp(srp_only, b_hex))
    want = ("InvalidParameterException", "USER_AUTH flow not enabled for this client")
    assert got == want, f"USER_AUTH PASSWORD_SRP on a client without ALLOW_USER_AUTH: {got!r}, want {want!r}"

    # Twin client: ALLOW_USER_AUTH alone carries PASSWORD_SRP to tokens, while the classic flow it
    # does not list is refused there.
    twin = _choice_srp(choice, b_hex)
    _sign_in_with_verifier(idp, choice, pool_id, password, twin, b_secret, b_hex, username)
    c_secret, c_hex = _client_ephemeral()
    got = _refusal(
        lambda: idp.initiate_auth(
            ClientId=choice,
            AuthFlow="USER_SRP_AUTH",
            AuthParameters={"USERNAME": username, "SRP_A": c_hex},
        )
    )
    want = ("InvalidParameterException", "USER_SRP_AUTH is not enabled for the client.")
    assert got == want, f"USER_SRP_AUTH on a client listing only ALLOW_USER_AUTH: {got!r}, want {want!r}"

    # Restore: add ALLOW_USER_AUTH to the first client; the identical request now proceeds.
    idp.update_user_pool_client(
        UserPoolId=pool_id,
        ClientId=srp_only,
        ExplicitAuthFlows=["ALLOW_USER_SRP_AUTH", "ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )
    flows = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=srp_only)["UserPoolClient"][
        "ExplicitAuthFlows"
    ]
    assert "ALLOW_USER_AUTH" in flows, f"client flows after update: {sorted(flows)!r}"
    restored = _poll_choice(ctx, lambda: _choice_srp(srp_only, c_hex))
    _sign_in_with_verifier(idp, srp_only, pool_id, password, restored, c_secret, c_hex, username)


def _gone_ok(undo, *not_found: str):
    """Cleanup that treats only the resource's own not-found codes as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _run


class _Accepted(AssertionError):
    """A request expected to be refused was accepted."""


def _refusal(call) -> tuple[str, str]:
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise _Accepted(f"expected a refusal, got ChallengeName={resp.get('ChallengeName')!r}")


def _poll_choice(ctx, call) -> dict:
    """Retry while the updated client flows have not reached the auth path yet."""
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 30.0))
    pause = 1.0
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException":
                raise
            if time.monotonic() + pause > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("USER_AUTH stayed refused after ALLOW_USER_AUTH was added to the client")


def _as_bytes(value: int) -> bytes:
    """Big-endian bytes with a leading zero when the high bit is set (signed hex padding)."""
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    return b"\x00" + raw if raw[0] & 0x80 else raw


def _sha(*parts: bytes) -> int:
    return int.from_bytes(hashlib.sha256(b"".join(parts)).digest(), "big")


def _client_ephemeral() -> tuple[int, str]:
    while True:
        a = secrets.randbits(1024)
        big_a = pow(_G, a, _N)
        if big_a % _N:
            return a, format(big_a, "x")


def _sign_in_with_verifier(idp, client_id, pool_id, password, challenge, a, a_hex, username):
    """Answer PASSWORD_VERIFIER with a locally computed claim and check the tokens by GetUser."""
    assert challenge.get("ChallengeName") == "PASSWORD_VERIFIER", (
        f"expected a PASSWORD_VERIFIER challenge, got {challenge.get('ChallengeName')!r}"
    )
    params = challenge["ChallengeParameters"]
    srp_user = params["USER_ID_FOR_SRP"]
    big_b = int(params["SRP_B"], 16)
    salt = int(params["SALT"], 16)
    block = params["SECRET_BLOCK"]
    assert big_b % _N, "SRP_B is zero modulo N"

    pool_label = pool_id.split("_", 1)[1]
    k = _sha(_as_bytes(_N), _as_bytes(_G))
    u = _sha(_as_bytes(int(a_hex, 16)), _as_bytes(big_b))
    inner = hashlib.sha256(f"{pool_label}{srp_user}:{password}".encode()).digest()
    x = _sha(_as_bytes(salt), inner)
    shared = pow((big_b - k * pow(_G, x, _N)) % _N, a + u * x, _N)
    prk = hmac.new(_as_bytes(u), _as_bytes(shared), hashlib.sha256).digest()
    key = hmac.new(prk, b"Caldera Derived Key\x01", hashlib.sha256).digest()[:16]

    now = time.gmtime()
    stamp = time.strftime("%a %b ", now) + str(now.tm_mday) + time.strftime(" %H:%M:%S UTC %Y", now)
    message = pool_label.encode() + srp_user.encode() + base64.b64decode(block) + stamp.encode()
    claim = base64.b64encode(hmac.new(key, message, hashlib.sha256).digest()).decode()

    answer = {
        "ClientId": client_id,
        "ChallengeName": "PASSWORD_VERIFIER",
        "ChallengeResponses": {
            "USERNAME": srp_user,
            "PASSWORD_CLAIM_SECRET_BLOCK": block,
            "PASSWORD_CLAIM_SIGNATURE": claim,
            "TIMESTAMP": stamp,
        },
    }
    if challenge.get("Session"):
        answer["Session"] = challenge["Session"]
    done = idp.respond_to_auth_challenge(**answer)
    result = done.get("AuthenticationResult") or {}
    assert result.get("AccessToken"), f"PASSWORD_VERIFIER answer returned keys {sorted(done)!r}"
    who = idp.get_user(AccessToken=result["AccessToken"])["Username"]
    assert who == username, f"GetUser with the issued token named {who!r}, want {username!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
