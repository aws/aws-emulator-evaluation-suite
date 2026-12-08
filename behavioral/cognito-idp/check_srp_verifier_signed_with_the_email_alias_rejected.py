"""srp-verifier-signed-with-the-email-alias-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "srp-verifier-signed-with-the-email-alias-rejected"
GROUP = "srp-auth"
SERVICES = ["cognito-idp"]

# RFC 3526 3072-bit MODP group, the group Cognito's SRP uses with generator 2.
_GROUP_PRIME = int(
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404dd"
    "ef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f"
    "83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b"
    "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa0510"
    "15728e5a8aaac42dad33170d04507a33a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7"
    "abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864d87602733ec86a64521f2b18177b200c"
    "bbe117577a615d6c770988c0bad946e208e24fa074e5ab3143db5bfce0fd108e4b82d120a93ad2caffffffffffffffff",
    16,
)
_GEN = 2
_SECRET = "Lp4$nTq8-Ys3vBd"
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _signed_bytes(value: int) -> bytes:
    """Big-endian bytes with a zero sign byte when the top bit is set, as SRP hashes them."""
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    return b"\x00" + raw if raw[0] >= 0x80 else raw


def _h(*chunks: bytes) -> int:
    return int.from_bytes(hashlib.sha256(b"".join(chunks)).digest(), "big")


def _clock_string() -> str:
    """UTC time as 'Mon Jan 5 09:04:03 UTC 2026': the day of month carries no leading zero."""
    now = time.gmtime()
    day_and_time = f"{now.tm_mday} {time.strftime('%H:%M:%S', now)}"
    return f"{time.strftime('%a %b', now)} {day_and_time} UTC {now.tm_year}"


def _claim(pool_suffix: str, user_id: str, password: str, a: int, big_a: int, params: dict):
    """PASSWORD_VERIFIER responses for one challenge, signed as ``user_id``."""
    big_b = int(params["SRP_B"], 16)
    salt = int(params["SALT"], 16)
    multiplier = _h(_signed_bytes(_GROUP_PRIME), _signed_bytes(_GEN))
    scramble = _h(_signed_bytes(big_a), _signed_bytes(big_b))
    identity = hashlib.sha256(f"{pool_suffix}{user_id}:{password}".encode()).digest()
    x = _h(_signed_bytes(salt), identity)
    shared = pow(
        (big_b - multiplier * pow(_GEN, x, _GROUP_PRIME)) % _GROUP_PRIME,
        a + scramble * x,
        _GROUP_PRIME,
    )
    extract = hmac.new(_signed_bytes(scramble), _signed_bytes(shared), hashlib.sha256).digest()
    key = hmac.new(extract, b"Caldera Derived Key\x01", hashlib.sha256).digest()[:16]
    stamp = _clock_string()
    block = base64.b64decode(params["SECRET_BLOCK"])
    message = pool_suffix.encode() + user_id.encode() + block + stamp.encode()
    signature = base64.b64encode(hmac.new(key, message, hashlib.sha256).digest()).decode()
    return {
        "PASSWORD_CLAIM_SECRET_BLOCK": params["SECRET_BLOCK"],
        "PASSWORD_CLAIM_SIGNATURE": signature,
        "TIMESTAMP": stamp,
    }


def _gone_ok(undo, *codes: str):
    """Cleanup that tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _refusal(call):
    """(code, message) the call is refused with; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted: {sorted(got)!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """In an email-username pool, a PASSWORD_VERIFIER claim keyed on the email the user typed, not on
    USER_ID_FOR_SRP, is refused with NotAuthorizedException and issues no tokens, while the same
    password signed as USER_ID_FOR_SRP on a fresh challenge signs the user in."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-srpalias-"),
        UsernameAttributes=["email"],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-srpalias-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    email = f"{ctx.unique_name('srpalias-')}@example.com".lower()
    internal = idp.admin_create_user(
        UserPoolId=pool_id, Username=email, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": email},
                        {"Name": "email_verified", "Value": "true"}],
    )["User"]["Username"]
    ctx.on_cleanup(_gone_ok(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=internal),
                            "UserNotFoundException", "ResourceNotFoundException"))
    assert _UUID.match(internal), f"an email-username pool stored the user as {internal!r}, not a UUID"
    idp.admin_set_user_password(UserPoolId=pool_id, Username=email, Password=_SECRET,
                                Permanent=True)
    suffix = pool_id.split("_", 1)[1]

    def _challenge():
        a = secrets.randbits(256)
        big_a = pow(_GEN, a, _GROUP_PRIME)
        start = idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_SRP_AUTH",
            AuthParameters={"USERNAME": email, "SRP_A": format(big_a, "x")},
        )
        assert start.get("ChallengeName") == "PASSWORD_VERIFIER", (
            f"USER_SRP_AUTH answered {start.get('ChallengeName')!r}, expected PASSWORD_VERIFIER"
        )
        params = start["ChallengeParameters"]
        assert params.get("USER_ID_FOR_SRP") == internal, (
            "USER_ID_FOR_SRP is not the user's internal username"
        )
        return a, big_a, start

    def _answer(start, answers):
        extra = {"Session": start["Session"]} if start.get("Session") else {}
        return idp.respond_to_auth_challenge(
            ClientId=client_id, ChallengeName="PASSWORD_VERIFIER", ChallengeResponses=answers,
            **extra,
        )

    a, big_a, start = _challenge()
    keyed_on_email = _claim(suffix, email, _SECRET, a, big_a, start["ChallengeParameters"])
    keyed_on_email["USERNAME"] = internal
    got = _refusal(lambda: _answer(start, keyed_on_email))
    assert got == ("NotAuthorizedException", "Incorrect username or password."), (
        f"a claim keyed on the email was refused with {got!r}"
    )
    after = idp.admin_get_user(UserPoolId=pool_id, Username=internal)
    assert after["UserStatus"] == "CONFIRMED" and after["Enabled"] is True, (
        f"the refused claim left the user {after['UserStatus']!r}, enabled={after['Enabled']!r}"
    )

    a, big_a, start = _challenge()
    keyed_on_id = _claim(suffix, internal, _SECRET, a, big_a, start["ChallengeParameters"])
    keyed_on_id["USERNAME"] = internal
    done = _answer(start, keyed_on_id)
    assert "ChallengeName" not in done, f"the control claim led to {done.get('ChallengeName')!r}"
    token = done["AuthenticationResult"]["AccessToken"]
    me = idp.get_user(AccessToken=token)
    assert me["Username"] == internal, "the control claim signed in a different user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
