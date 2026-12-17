"""password-verifier-answer-through-a-client-without-srp-flow-completes."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "password-verifier-answer-through-a-client-without-srp-flow-completes"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

SRP_FLOWS = ["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
PASSWORD_FLOWS = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
NOT_ENABLED = ("InvalidParameterException", "USER_SRP_AUTH is not enabled for the client.")
WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _arctan_inverse(x: int, one: int) -> int:
    """arctan(1/x) scaled by ``one``, by its alternating series."""
    total, term, k, sign = 0, one // x, 1, 1
    while term:
        total += sign * (term // k)
        term //= x * x
        k += 2
        sign = -sign
    return total


def _group_prime() -> int:
    """The RFC 3526 3072-bit MODP prime, from its defining formula with Machin's pi."""
    guard = 64
    one = 1 << (2942 + guard)
    pi_scaled = 16 * _arctan_inverse(5, one) - 4 * _arctan_inverse(239, one)
    return (1 << 3072) - (1 << 3008) - 1 + (1 << 64) * ((pi_scaled >> guard) + 1690314)


N = _group_prime()
G = 2


def _hex(value: int) -> str:
    """Even-length hex, with a leading 00 byte when the high bit is set (a signed big integer)."""
    text = format(value, "x")
    if len(text) % 2:
        text = "0" + text
    elif text[0] in "89abcdef":
        text = "00" + text
    return text


def _sha_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().rjust(64, "0")


def _sha_int(hex_text: str) -> int:
    return int(_sha_hex(bytes.fromhex(hex_text)), 16)


K_MULT = _sha_int(_hex(N) + _hex(G))


def _timestamp() -> str:
    """The UTC sign-in time as ``Mon Jan 5 09:03:07 UTC 2026``, day of month unpadded."""
    now = datetime.now(timezone.utc)
    return (
        f"{WEEKDAYS[now.weekday()]} {MONTHS[now.month - 1]} {now.day} "
        f"{now:%H:%M:%S} UTC {now.year}"
    )


def _srp_start() -> tuple[int, int]:
    """A fresh client secret ``a`` and its public value ``A = g^a mod N``."""
    while True:
        a = secrets.randbits(1024)
        big_a = pow(G, a, N)
        if big_a % N:
            return a, big_a


def _password_claim(pool_id: str, a: int, big_a: int, params: dict, password: str) -> dict:
    """The PASSWORD_VERIFIER answer for ``params``: the HMAC proof over pool, user, block and time."""
    pool_name = pool_id.split("_", 1)[1]
    user_id = params["USER_ID_FOR_SRP"]
    big_b = int(params["SRP_B"], 16)
    salt = int(params["SALT"], 16)
    u = _sha_int(_hex(big_a) + _hex(big_b))
    assert u != 0, "the scrambling parameter hashed to zero"
    inner = _sha_hex(f"{pool_name}{user_id}:{password}".encode())
    x = _sha_int(_hex(salt) + inner)
    shared = pow(big_b - K_MULT * pow(G, x, N), a + u * x, N)
    prk = hmac.new(bytes.fromhex(_hex(u)), bytes.fromhex(_hex(shared)), hashlib.sha256).digest()
    key = hmac.new(prk, b"Caldera Derived Key\x01", hashlib.sha256).digest()[:16]
    stamp = _timestamp()
    message = (
        pool_name.encode() + user_id.encode() + base64.b64decode(params["SECRET_BLOCK"]) + stamp.encode()
    )
    signature = base64.b64encode(hmac.new(key, message, hashlib.sha256).digest()).decode()
    return {
        "USERNAME": user_id,
        "PASSWORD_CLAIM_SECRET_BLOCK": params["SECRET_BLOCK"],
        "PASSWORD_CLAIM_SIGNATURE": signature,
        "TIMESTAMP": stamp,
    }


def _claims(jwt: str) -> dict:
    payload = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A PASSWORD_VERIFIER challenge opened through a client that allows USER_SRP_AUTH completes when
    answered through a client of the same pool that does not, which still refuses an SRP start.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pvnosrp-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    def new_client(flows: list) -> str:
        return idp.create_user_pool_client(
            UserPoolId=pool_id,
            ClientName=ctx.unique_name("sim2real-pvnosrp-app-"),
            ExplicitAuthFlows=flows,
            GenerateSecret=False,
        )["UserPoolClient"]["ClientId"]

    srp_client = new_client(SRP_FLOWS)
    plain_client = new_client(PASSWORD_FLOWS)

    username = ctx.unique_name("sim2real-pvnosrp-user-")
    password = "Pn1!" + secrets.token_hex(8) + "aZ"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)

    def open_srp() -> tuple[int, int, dict]:
        a, big_a = _srp_start()
        out = idp.initiate_auth(
            ClientId=srp_client,
            AuthFlow="USER_SRP_AUTH",
            AuthParameters={"USERNAME": username, "SRP_A": format(big_a, "x")},
        )
        assert out.get("ChallengeName") == "PASSWORD_VERIFIER", (
            f"USER_SRP_AUTH opened challenge {out.get('ChallengeName')!r}, expected PASSWORD_VERIFIER"
        )
        return a, big_a, out

    def answer(on_client: str, a: int, big_a: int, out: dict):
        return lambda: idp.respond_to_auth_challenge(
            ClientId=on_client,
            ChallengeName="PASSWORD_VERIFIER",
            ChallengeResponses=_password_claim(pool_id, a, big_a, out["ChallengeParameters"], password),
        )

    def owner(result: dict) -> str:
        return idp.get_user(AccessToken=result["AuthenticationResult"]["AccessToken"])["Username"]

    # The same proof through the client that allows SRP signs the user in.
    control = answer(srp_client, *open_srp())()
    assert owner(control) == username, "the SRP access token names a different user"

    crossed = answer(plain_client, *open_srp())()
    assert owner(crossed) == username, "the answer through the other client named a different user"
    issued_for = _claims(crossed["AuthenticationResult"]["AccessToken"])["client_id"]
    assert issued_for == plain_client, (
        f"the access token names {'the SRP client' if issued_for == srp_client else 'a third client'}"
        ", not the client the answer was sent through"
    )

    # The answering client still serves its own flow for the same user.
    plain = idp.initiate_auth(
        ClientId=plain_client,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )
    assert owner(plain) == username, "USER_PASSWORD_AUTH on the answering client named another user"
    srp_start = _refusal(
        lambda: idp.initiate_auth(
            ClientId=plain_client,
            AuthFlow="USER_SRP_AUTH",
            AuthParameters={"USERNAME": username, "SRP_A": format(_srp_start()[1], "x")},
        )
    )
    assert srp_start == NOT_ENABLED, f"USER_SRP_AUTH on the client without it answered {srp_start!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
