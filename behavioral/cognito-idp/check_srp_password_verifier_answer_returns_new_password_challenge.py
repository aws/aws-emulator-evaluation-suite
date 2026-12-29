"""srp-password-verifier-answer-returns-new-password-challenge."""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import re
import secrets
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'srp-password-verifier-answer-returns-new-password-challenge'
GROUP = 'srp'
SERVICES = ['cognito-idp']

# RFC 3526 3072-bit MODP prime, the SRP group user pools use, with generator 2.
_N_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"
)
_N = int(_N_HEX, 16)
_G = 2
_DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _even_hex(value) -> str:
    """Hex of ``value`` padded to whole bytes with a clear sign bit, as the SRP hashes expect."""
    text = value if isinstance(value, str) else format(value, "x")
    if len(text) % 2:
        return "0" + text
    return "00" + text if text[0] in "89abcdefABCDEF" else text


def _h(hex_text: str) -> str:
    return hashlib.sha256(bytes.fromhex(hex_text)).hexdigest()


_K = int(_h("00" + _N_HEX + "0" + format(_G, "x")), 16)


def _timestamp() -> str:
    now = datetime.datetime.now(datetime.timezone.utc)
    return (f"{_DAYS[now.weekday()]} {_MONTHS[now.month - 1]} {now.day} "
            f"{now:%H:%M:%S} UTC {now.year}")


def _claim(pool_id: str, params: dict, password: str, a: int, big_a: int) -> dict:
    """ChallengeResponses for PASSWORD_VERIFIER, derived from the server's SALT, SRP_B and block."""
    pool_label = pool_id.split("_", 1)[1]
    user_id = params["USER_ID_FOR_SRP"]
    big_b = int(params["SRP_B"], 16)
    u = int(_h(_even_hex(big_a) + _even_hex(big_b)), 16)
    inner = hashlib.sha256(f"{pool_label}{user_id}:{password}".encode()).hexdigest()
    x = int(_h(_even_hex(params["SALT"]) + inner), 16)
    s = pow(big_b - _K * pow(_G, x, _N), a + u * x, _N)
    prk = hmac.new(bytes.fromhex(_even_hex(format(u, "x"))), bytes.fromhex(_even_hex(s)),
                   hashlib.sha256).digest()
    key = hmac.new(prk, b"Caldera Derived Key\x01", hashlib.sha256).digest()[:16]
    stamp = _timestamp()
    msg = (pool_label.encode() + user_id.encode() + base64.b64decode(params["SECRET_BLOCK"])
           + stamp.encode())
    signature = base64.b64encode(hmac.new(key, msg, hashlib.sha256).digest()).decode()
    return {"USERNAME": user_id, "TIMESTAMP": stamp,
            "PASSWORD_CLAIM_SECRET_BLOCK": params["SECRET_BLOCK"],
            "PASSWORD_CLAIM_SIGNATURE": signature}


def _srp_start(idp, client_id: str, username: str) -> tuple:
    """Open USER_SRP_AUTH; (a, A, PASSWORD_VERIFIER response)."""
    a = secrets.randbelow(_N - 2) + 1
    big_a = pow(_G, a, _N)
    resp = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_SRP_AUTH",
                             AuthParameters={"USERNAME": username, "SRP_A": format(big_a, "x")})
    assert resp.get("ChallengeName") == "PASSWORD_VERIFIER", (
        f"USER_SRP_AUTH should open with PASSWORD_VERIFIER, got {resp.get('ChallengeName')!r}"
    )
    return a, big_a, resp


def _cleanup_pool(idp, pool_id: str):
    def _undo() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _undo


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An admin-created user's correct SRP password proof is answered with another challenge,
    NEW_PASSWORD_REQUIRED; answering that issues tokens, and the next SRP sign-in has no extra step.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-authentication-flow-methods.html
    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_RespondToAuthChallenge.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-srpchain-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_cleanup_pool(idp, pool_id))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"CreateUserPool returned an Id not of the form {ctx.region}_<alphanumeric>, {len(pool_id)} chars"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="srp-client",
        ExplicitAuthFlows=["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"CreateUserPoolClient returned a ClientId outside [\\w+]{{1,128}}, {len(client_id)} chars"
    )
    username = f"srp-{uuid.uuid4().hex[:10]}"
    temporary = f"Tm6!{uuid.uuid4().hex}"
    chosen = f"Ch9?{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
                          TemporaryPassword=temporary)

    a, big_a, opened = _srp_start(idp, client_id, username)
    second = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="PASSWORD_VERIFIER",
        ChallengeResponses=_claim(pool_id, opened["ChallengeParameters"], temporary, a, big_a),
    )
    assert second.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"a valid proof of a temporary password should be answered with NEW_PASSWORD_REQUIRED, got "
        f"{second.get('ChallengeName')!r} with keys {sorted(second)!r}"
    )
    assert "AuthenticationResult" not in second, "the intermediate challenge must not carry tokens"
    assert second.get("Session"), "NEW_PASSWORD_REQUIRED came back without a Session"

    final = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="NEW_PASSWORD_REQUIRED", Session=second["Session"],
        ChallengeResponses={"USERNAME": username, "NEW_PASSWORD": chosen},
    )
    tokens = final.get("AuthenticationResult") or {}
    assert tokens.get("AccessToken"), (
        f"answering NEW_PASSWORD_REQUIRED should end the sequence with tokens, got "
        f"{final.get('ChallengeName')!r}"
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "CONFIRMED", f"after the new password the user status is {status!r}"

    a, big_a, reopened = _srp_start(idp, client_id, username)
    again = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="PASSWORD_VERIFIER",
        ChallengeResponses=_claim(pool_id, reopened["ChallengeParameters"], chosen, a, big_a),
    )
    assert again.get("ChallengeName") is None and (again.get("AuthenticationResult") or {}).get(
        "AccessToken"), (
        f"a proof of the chosen password should issue tokens at once, got "
        f"{again.get('ChallengeName')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
