"""user-srp-auth-secret-client-needs-secret-hash-rejected."""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import re
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-srp-auth-secret-client-needs-secret-hash-rejected"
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


def _secret_hash(client_id: str, client_secret: str, username: str) -> str:
    digest = hmac.new(client_secret.encode(), (username + client_id).encode(), hashlib.sha256).digest()
    return base64.b64encode(digest).decode()


def _jwt_claims(token: str) -> dict:
    body = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """USER_SRP_AUTH on an app client with a secret is refused without SECRET_HASH; with it, the
    SRP exchange completes and issues ID and access tokens for that client and user.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/signing-up-users-in-your-app.html#cognito-user-pools-computing-secret-hash
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-srpsecret-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert POOL_ID_SHAPE.match(pool_id), f"CreateUserPool returned a pool id of unexpected shape {pool_id!r}"

    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-srpsecret-app-"),
        ExplicitAuthFlows=["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        GenerateSecret=True,
    )["UserPoolClient"]
    client_id, client_secret = app["ClientId"], app["ClientSecret"]
    ctx.on_cleanup(_drop(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    assert CLIENT_ID_SHAPE.match(client_id), (
        f"CreateUserPoolClient returned a client id of unexpected shape {client_id!r}"
    )

    username = ctx.unique_name("sim2real-srpsecret-user-")
    password = f"Pw{secrets.token_hex(8)}!Zz9"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_drop(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)

    a = secrets.randbits(256) | 1
    srp_a = format(pow(_G, a, _N), "x")

    got = _refusal(lambda: idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_SRP_AUTH",
        AuthParameters={"USERNAME": username, "SRP_A": srp_a},
    ))
    code, message = got[0], got[1].replace(client_id, "<client>")
    assert (code, message) == (
        "NotAuthorizedException",
        "Client <client> is configured with secret but SECRET_HASH was not received",
    ), f"USER_SRP_AUTH without SECRET_HASH answered {code!r} with {message!r}"

    start = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_SRP_AUTH",
        AuthParameters={
            "USERNAME": username, "SRP_A": srp_a,
            "SECRET_HASH": _secret_hash(client_id, client_secret, username),
        },
    )
    assert start.get("ChallengeName") == "PASSWORD_VERIFIER", (
        f"USER_SRP_AUTH with SECRET_HASH answered challenge {start.get('ChallengeName')!r}"
    )
    params = start["ChallengeParameters"]
    user_id = params["USER_ID_FOR_SRP"]
    answer = _claim(pool_id, user_id, password, a, params)
    answer["SECRET_HASH"] = _secret_hash(client_id, client_secret, user_id)
    done = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="PASSWORD_VERIFIER", ChallengeResponses=answer,
    )
    result = done.get("AuthenticationResult")
    assert result and result.get("AccessToken") and result.get("IdToken"), (
        f"the PASSWORD_VERIFIER answer issued no tokens: {sorted(done)!r}"
    )

    who = idp.get_user(AccessToken=result["AccessToken"])["Username"]
    assert who == username, f"the SRP tokens belong to {who!r}, not the user who signed in"
    id_claims = _jwt_claims(result["IdToken"])
    assert (id_claims.get("aud"), id_claims.get("token_use"), id_claims.get("cognito:username")) == (
        client_id, "id", username,
    ), f"ID token audience, use and username were {id_claims.get('aud')!r}, "\
        f"{id_claims.get('token_use')!r}, {id_claims.get('cognito:username')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
