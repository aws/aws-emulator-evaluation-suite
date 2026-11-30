"""user-srp-auth-rejected-until-client-allows-srp-flow."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-srp-auth-rejected-until-client-allows-srp-flow"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

SECRET = "Cedar-Pebble-64#wave"
NO_SRP = ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_PASSWORD_AUTH"]
WITH_SRP = ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_PASSWORD_AUTH", "ALLOW_USER_SRP_AUTH"]

# RFC 5054 3072-bit group, the modulus Cognito user pools use for SRP.
GROUP_N = int(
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
GENERATOR = 2
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _even_hex(value) -> str:
    """Hex of ``value`` padded to whole bytes, with a leading 00 byte when the top bit is set."""
    text = value if isinstance(value, str) else format(value, "x")
    if len(text) % 2:
        return "0" + text
    return "00" + text if text[0] in "89abcdefABCDEF" else text


def _digest_hex(hex_text: str) -> int:
    return int(hashlib.sha256(bytes.fromhex(hex_text)).hexdigest(), 16)


def _claim_time() -> str:
    """UTC time as 'Wed Nov 5 09:04:01 UTC 2026', day of month unpadded, English names."""
    t = time.gmtime()
    return (f"{DAYS[t.tm_wday]} {MONTHS[t.tm_mon - 1]} {t.tm_mday} "
            f"{t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d} UTC {t.tm_year}")


def _ephemeral():
    """A fresh private value and its public SRP_A."""
    a = secrets.randbelow(GROUP_N - 2) + 1
    return a, pow(GENERATOR, a, GROUP_N)


def _claim(pool_id, a, big_a, params, password):
    """PASSWORD_VERIFIER challenge responses proving ``password`` for the challenged user."""
    pool_part = pool_id.split("_", 1)[1]
    who = params["USER_ID_FOR_SRP"]
    big_b = int(params["SRP_B"], 16)
    k = _digest_hex(_even_hex(GROUP_N) + _even_hex(GENERATOR))
    u = _digest_hex(_even_hex(big_a) + _even_hex(big_b))
    inner = hashlib.sha256(f"{pool_part}{who}:{password}".encode()).hexdigest()
    x = _digest_hex(_even_hex(params["SALT"]) + inner)
    base = (big_b - k * pow(GENERATOR, x, GROUP_N)) % GROUP_N
    shared = pow(base, a + u * x, GROUP_N)
    prk = hmac.new(bytes.fromhex(_even_hex(u)), bytes.fromhex(_even_hex(shared)),
                   hashlib.sha256).digest()
    key = hmac.new(prk, b"Caldera Derived Key\x01", hashlib.sha256).digest()[:16]
    stamp = _claim_time()
    message = (pool_part.encode() + who.encode() + base64.b64decode(params["SECRET_BLOCK"])
               + stamp.encode())
    signature = base64.b64encode(hmac.new(key, message, hashlib.sha256).digest()).decode()
    return {
        "USERNAME": who,
        "PASSWORD_CLAIM_SECRET_BLOCK": params["SECRET_BLOCK"],
        "PASSWORD_CLAIM_SIGNATURE": signature,
        "TIMESTAMP": stamp,
    }


def _until(probe, what, budget_s=90.0):
    """Re-run ``probe`` every 2 s until it returns a truthy value; raise once ``budget_s`` passes."""
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f} s")
        time.sleep(2)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(out)!r}")


def _drop_pool(idp, pool_id):
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """USER_SRP_AUTH is refused on a client without ALLOW_USER_SRP_AUTH while its password flow
    signs in, and the identical SRP sign-in completes with tokens once the client adds the flow.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-srpoff-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _drop_pool(idp, pid))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-srpoff-app-"),
        ExplicitAuthFlows=NO_SRP,
    )["UserPoolClient"]["ClientId"]
    user = ctx.unique_name("srpoff-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=SECRET, Permanent=True)

    def srp_start():
        a, big_a = _ephemeral()
        out = idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_SRP_AUTH",
            AuthParameters={"USERNAME": user, "SRP_A": format(big_a, "x")},
        )
        return a, big_a, out

    got = _refusal(srp_start)
    assert got == ("InvalidParameterException", "USER_SRP_AUTH is not enabled for the client."), (
        f"USER_SRP_AUTH on a client without the SRP flow answered {got!r}"
    )

    # The flow the client does list signs the same user in.
    plain = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": SECRET},
    )["AuthenticationResult"]
    assert idp.get_user(AccessToken=plain["AccessToken"])["Username"] == user, (
        "the password sign-in token resolves to a different user"
    )

    idp.update_user_pool_client(UserPoolId=pool_id, ClientId=client_id, ExplicitAuthFlows=WITH_SRP)
    stored = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)
    flows = sorted(stored["UserPoolClient"]["ExplicitAuthFlows"])
    assert flows == WITH_SRP, f"the updated client stores flows {flows!r}"

    def opened():
        try:
            return srp_start()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException":
                raise
            return None

    a, big_a, out = _until(opened, "USER_SRP_AUTH accepted after the client added the flow")
    assert out.get("ChallengeName") == "PASSWORD_VERIFIER", (
        f"USER_SRP_AUTH opened challenge {out.get('ChallengeName')!r}"
    )
    params = out["ChallengeParameters"]
    assert params["USER_ID_FOR_SRP"] == user, "the SRP challenge names a different user"
    done = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="PASSWORD_VERIFIER",
        ChallengeResponses=_claim(pool_id, a, big_a, params, SECRET),
    )
    result = done.get("AuthenticationResult")
    assert result, f"PASSWORD_VERIFIER answered {sorted(done)!r} instead of tokens"
    me = idp.get_user(AccessToken=result["AccessToken"])
    assert me["Username"] == user, "the SRP access token resolves to a different user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
