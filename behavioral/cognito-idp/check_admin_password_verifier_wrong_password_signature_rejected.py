"""admin-password-verifier-wrong-password-signature-rejected."""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import re
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-password-verifier-wrong-password-signature-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

POOL_ID_SHAPE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d_[A-Za-z0-9]+$")
CLIENT_ID_SHAPE = re.compile(r"^[a-z0-9]{20,}$")


def _modp_3072() -> int:
    """The RFC 3526 3072-bit MODP prime, rebuilt from its definition in terms of pi."""
    bits = 2942 + 80

    def arctan_inv(x: int) -> int:
        one = 1 << bits
        term = one // x
        total, n, sign, x2 = term, 1, 1, x * x
        while term:
            term //= x2
            n += 2
            sign = -sign
            total += sign * (term // n)
        return total

    pi_scaled = 16 * arctan_inv(5) - 4 * arctan_inv(239)
    pi_floor = pi_scaled >> (bits - 2942)
    return (1 << 3072) - (1 << 3008) - 1 + (1 << 64) * (pi_floor + 1690314)


_N = _modp_3072()
_G = 2


def _hex_padded(value: int) -> str:
    """Even-length hex with a leading 00 when the high bit is set, as the SRP peer hashes it."""
    text = format(value, "x")
    if len(text) % 2:
        text = "0" + text
    elif text[0] in "89abcdef":
        text = "00" + text
    return text


def _h(*hex_parts: str) -> int:
    return int(hashlib.sha256(bytes.fromhex("".join(hex_parts))).hexdigest(), 16)


def _claim(pool_id: str, user_id: str, password: str, a: int, params: dict) -> dict:
    """The PASSWORD_VERIFIER answer: the SRP session key signs pool, user, secret block and time."""
    big_a = pow(_G, a, _N)
    big_b = int(params["SRP_B"], 16)
    salt = int(params["SALT"], 16)
    pool_part = pool_id.split("_", 1)[1]
    u = _h(_hex_padded(big_a), _hex_padded(big_b))
    k = _h(_hex_padded(_N), _hex_padded(_G))
    inner = hashlib.sha256(f"{pool_part}{user_id}:{password}".encode()).hexdigest()
    x = _h(_hex_padded(salt), inner)
    shared = pow((big_b - k * pow(_G, x, _N)) % _N, a + u * x, _N)
    prk = hmac.new(bytes.fromhex(_hex_padded(u)), bytes.fromhex(_hex_padded(shared)), hashlib.sha256).digest()
    key = hmac.new(prk, b"Caldera Derived Key\x01", hashlib.sha256).digest()[:16]
    now = datetime.datetime.now(datetime.timezone.utc)
    stamp = f"{now:%a %b} {now.day} {now:%H:%M:%S} UTC {now.year}"
    message = (pool_part + user_id).encode() + base64.b64decode(params["SECRET_BLOCK"]) + stamp.encode()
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
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _drop(fn, *gone_codes: str):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return undo


def _verifier_challenge(idp, pool_id: str, client_id: str, username: str) -> tuple[int, dict]:
    """A fresh SRP secret and the PASSWORD_VERIFIER parameters AdminInitiateAuth answers with."""
    a = secrets.randbits(256) | 1
    start = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="USER_SRP_AUTH",
        AuthParameters={"USERNAME": username, "SRP_A": format(pow(_G, a, _N), "x")},
    )
    assert start.get("ChallengeName") == "PASSWORD_VERIFIER", (
        f"AdminInitiateAuth USER_SRP_AUTH answered challenge {start.get('ChallengeName')!r}"
    )
    return a, start["ChallengeParameters"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """AdminRespondToAuthChallenge refuses a PASSWORD_VERIFIER signature derived from a wrong
    password, while a signature from the right password signs the user in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-authentication-flow-methods.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-srpadmin-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert POOL_ID_SHAPE.match(pool_id), f"CreateUserPool returned a pool id of unexpected shape {pool_id!r}"

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-srpadmin-app-"),
        ExplicitAuthFlows=["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        GenerateSecret=False,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_drop(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    assert CLIENT_ID_SHAPE.match(client_id), (
        f"CreateUserPoolClient returned a client id of unexpected shape {client_id!r}"
    )

    username = ctx.unique_name("sim2real-srpadmin-user-")
    password = f"Pw{secrets.token_hex(8)}!Zz9"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_drop(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)

    a, params = _verifier_challenge(idp, pool_id, client_id, username)
    wrong = _claim(pool_id, params["USER_ID_FOR_SRP"], password + "x", a, params)
    got = _refusal(lambda: idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id,
        ChallengeName="PASSWORD_VERIFIER", ChallengeResponses=wrong,
    ))
    assert got == ("NotAuthorizedException", "Incorrect username or password."), (
        f"a signature from the wrong password answered {got!r}"
    )

    status = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "CONFIRMED", f"after the refused answer the user is {status!r}"

    a, params = _verifier_challenge(idp, pool_id, client_id, username)
    right = _claim(pool_id, params["USER_ID_FOR_SRP"], password, a, params)
    done = idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id,
        ChallengeName="PASSWORD_VERIFIER", ChallengeResponses=right,
    )
    result = done.get("AuthenticationResult")
    assert result and result.get("AccessToken"), (
        f"the right-password signature issued no tokens: {sorted(done)!r}"
    )
    who = idp.get_user(AccessToken=result["AccessToken"])["Username"]
    assert who == username, f"the tokens belong to {who!r}, not the user who signed in"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
