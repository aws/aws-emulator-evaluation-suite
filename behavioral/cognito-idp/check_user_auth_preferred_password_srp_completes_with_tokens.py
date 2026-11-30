"""user-auth-preferred-password-srp-completes-with-tokens."""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-auth-preferred-password-srp-completes-with-tokens"
GROUP = "choice-based-sign-in"
SERVICES = ["cognito-idp"]

_PASSWORD = "Zq6!mDv3#kRy8Wns"
_DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _modp3072() -> int:
    """The RFC 3526 3072-bit MODP prime, built from its defining formula with Machin's pi."""
    bits = 3200
    unit = 1 << bits

    def atan_inv(x: int) -> int:
        total = term = unit // x
        n, sign = 1, -1
        while term:
            term //= x * x
            n += 2
            total += sign * (term // n)
            sign = -sign
        return total

    pi_fixed = 4 * (4 * atan_inv(5) - atan_inv(239))
    return 2**3072 - 2**3008 - 1 + 2**64 * ((pi_fixed >> (bits - 2942)) + 1690314)


def _pad(n: int) -> str:
    """Even-length hex of ``n`` with a leading zero byte when the high bit is set."""
    h = format(n, "x")
    if len(h) % 2:
        h = "0" + h
    elif h[0] in "89abcdef":
        h = "00" + h
    return h


def _h(hex_str: str) -> int:
    return int(hashlib.sha256(bytes.fromhex(hex_str)).hexdigest(), 16)


def _timestamp(now: datetime.datetime) -> str:
    """The UTC timestamp form SRP password claims are signed over (day not zero-padded)."""
    return (f"{_DAYS[now.weekday()]} {_MONTHS[now.month - 1]} {now.day} "
            f"{now:%H:%M:%S} UTC {now.year}")


def _claim(pool_id: str, params: dict, a: int, big_a: int, n: int, password: str) -> dict:
    """PASSWORD_VERIFIER responses derived from the server's SRP_B and SALT."""
    g = 2
    k = _h(_pad(n) + _pad(g))
    big_b = int(params["SRP_B"], 16)
    salt = int(params["SALT"], 16)
    user_id = params["USER_ID_FOR_SRP"]
    pool_part = pool_id.split("_", 1)[1]
    inner = hashlib.sha256(f"{pool_part}{user_id}:{password}".encode()).hexdigest()
    x = _h(_pad(salt) + inner)
    u = _h(_pad(big_a) + _pad(big_b))
    s = pow((big_b - k * pow(g, x, n)) % n, a + u * x, n)
    prk = hmac.new(bytes.fromhex(_pad(u)), bytes.fromhex(_pad(s)), hashlib.sha256).digest()
    key = hmac.new(prk, b"Caldera Derived Key\x01", hashlib.sha256).digest()[:16]
    stamp = _timestamp(datetime.datetime.now(datetime.timezone.utc))
    block = params["SECRET_BLOCK"]
    msg = pool_part.encode() + user_id.encode() + base64.b64decode(block) + stamp.encode()
    sig = base64.b64encode(hmac.new(key, msg, hashlib.sha256).digest()).decode()
    return {"USERNAME": user_id, "PASSWORD_CLAIM_SECRET_BLOCK": block,
            "PASSWORD_CLAIM_SIGNATURE": sig, "TIMESTAMP": stamp}


def _jwt_claims(token: str) -> dict:
    segment = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """USER_AUTH with PREFERRED_CHALLENGE PASSWORD_SRP answers PASSWORD_VERIFIER, and a claim
    signed from the SRP session key completes sign-in with tokens naming the user and the client.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-uasrp-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
        Policies={
            "PasswordPolicy": {"MinimumLength": 8},
            "SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]},
        },
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-uasrp-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    username = ctx.unique_name("sim2real-uasrp-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
                          TemporaryPassword=_PASSWORD)
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                             "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)
    sub = {a["Name"]: a["Value"] for a in
           idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]}["sub"]

    n = _modp3072()
    a = secrets.randbelow(n - 2) + 1
    big_a = pow(2, a, n)
    start = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_AUTH",
        AuthParameters={"USERNAME": username, "PREFERRED_CHALLENGE": "PASSWORD_SRP",
                        "SRP_A": format(big_a, "x")},
    )
    assert start.get("ChallengeName") == "PASSWORD_VERIFIER", (
        f"PREFERRED_CHALLENGE PASSWORD_SRP must answer PASSWORD_VERIFIER, got "
        f"{start.get('ChallengeName')!r}"
    )
    params = start["ChallengeParameters"]
    assert set(params) >= {"SRP_B", "SALT", "SECRET_BLOCK", "USER_ID_FOR_SRP"}, (
        f"PASSWORD_VERIFIER parameters were {sorted(params)!r}"
    )
    assert int(params["SRP_B"], 16) % n != 0, "the server's SRP_B must be nonzero modulo N"

    done = idp.respond_to_auth_challenge(
        ClientId=client_id,
        ChallengeName="PASSWORD_VERIFIER",
        Session=start["Session"],
        ChallengeResponses=_claim(pool_id, params, a, big_a, n, _PASSWORD),
    )
    result = done.get("AuthenticationResult") or {}
    assert result.get("IdToken") and result.get("AccessToken"), (
        f"a correct SRP claim must issue tokens, response keys were {sorted(done)!r}"
    )
    id_claims = _jwt_claims(result["IdToken"])
    seen = (id_claims.get("token_use"), id_claims.get("sub"), id_claims.get("aud"),
            id_claims.get("cognito:username"))
    assert seen == ("id", sub, client_id, username), (
        f"ID token (token_use, sub, aud, cognito:username) mismatch: got {seen!r}"
    )
    me = idp.get_user(AccessToken=result["AccessToken"])
    assert me["Username"] == username, f"tokens belong to {me['Username']!r}, expected {username!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
