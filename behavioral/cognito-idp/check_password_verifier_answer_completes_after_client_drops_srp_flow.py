"""password-verifier-answer-completes-after-client-drops-srp-flow."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "password-verifier-answer-completes-after-client-drops-srp-flow"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

SRP_AND_PASSWORD = sorted(["ALLOW_USER_SRP_AUTH", "ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"])
PASSWORD_ONLY = sorted(["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"])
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
    """The app client's USER_SRP_AUTH gate applies when a sign-in starts: once the flow is dropped a
    fresh start is refused, while a PASSWORD_VERIFIER challenge issued before still yields tokens.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pvdrop-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-pvdrop-app-"),
        ExplicitAuthFlows=SRP_AND_PASSWORD,
        GenerateSecret=False,
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("sim2real-pvdrop-user-")
    password = "Pv1!" + secrets.token_hex(8) + "aZ"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)

    def open_srp() -> tuple[int, int, dict]:
        a, big_a = _srp_start()
        out = idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_SRP_AUTH",
            AuthParameters={"USERNAME": username, "SRP_A": format(big_a, "x")},
        )
        assert out.get("ChallengeName") == "PASSWORD_VERIFIER", (
            f"USER_SRP_AUTH opened challenge {out.get('ChallengeName')!r}, expected PASSWORD_VERIFIER"
        )
        return a, big_a, out

    def answer(a: int, big_a: int, out: dict, secret: str = password):
        return lambda: idp.respond_to_auth_challenge(
            ClientId=client_id,
            ChallengeName="PASSWORD_VERIFIER",
            ChallengeResponses=_password_claim(pool_id, a, big_a, out["ChallengeParameters"], secret),
        )

    def owner(result: dict) -> str:
        token = result["AuthenticationResult"]["AccessToken"]
        return idp.get_user(AccessToken=token)["Username"]

    # A full SRP sign-in on the client while the flow is allowed.
    control = answer(*open_srp())()
    assert "AuthenticationResult" in control, f"PASSWORD_VERIFIER answered {sorted(control)!r}"
    assert owner(control) == username, "the SRP access token names a different user"

    pending = open_srp()
    pending_wrong = open_srp()

    idp.update_user_pool_client(UserPoolId=pool_id, ClientId=client_id, ExplicitAuthFlows=PASSWORD_ONLY)
    stored = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]
    assert sorted(stored["ExplicitAuthFlows"]) == PASSWORD_ONLY, (
        f"the updated client stores flows {sorted(stored['ExplicitAuthFlows'])!r}"
    )

    # A fresh USER_SRP_AUTH start shows the client no longer allows the flow.
    fresh = _refusal(
        lambda: idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_SRP_AUTH",
            AuthParameters={"USERNAME": username, "SRP_A": format(_srp_start()[1], "x")},
        )
    )
    assert fresh == NOT_ENABLED, f"USER_SRP_AUTH on the narrowed client answered {fresh!r}"

    # The pending proof is still checked: one from a different password is refused.
    wrong = _refusal(answer(*pending_wrong, secret=password + "x"))
    assert wrong == ("NotAuthorizedException", "Incorrect username or password."), (
        f"a pending PASSWORD_VERIFIER answer from the wrong password answered {wrong!r}"
    )

    finished = answer(*pending)()
    assert "AuthenticationResult" in finished, (
        f"the PASSWORD_VERIFIER answer issued before the flow was dropped answered {sorted(finished)!r}"
    )
    assert owner(finished) == username, "the pending SRP challenge issued tokens for a different user"

    # The narrowed client still refuses a new start after the pending sign-in completed.
    after = _refusal(
        lambda: idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_SRP_AUTH",
            AuthParameters={"USERNAME": username, "SRP_A": format(_srp_start()[1], "x")},
        )
    )
    assert after == NOT_ENABLED, f"USER_SRP_AUTH after the pending sign-in answered {after!r}"

    plain = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )
    assert owner(plain) == username, "USER_PASSWORD_AUTH stopped working when only SRP was dropped"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
