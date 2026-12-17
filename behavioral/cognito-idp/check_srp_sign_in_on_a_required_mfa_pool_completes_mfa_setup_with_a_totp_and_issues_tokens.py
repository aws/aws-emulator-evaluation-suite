"""srp-sign-in-on-a-required-mfa-pool-completes-mfa-setup-with-a-totp-and-issues-tokens."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "srp-sign-in-on-a-required-mfa-pool-completes-mfa-setup-with-a-totp-and-issues-tokens"
GROUP = "srp-auth"
SERVICES = ["cognito-idp"]

# RFC 5054 3072-bit group, the modulus the user pool SRP exchange runs over.
_MODULUS = int(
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
_GENERATOR = 2
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


def _signed_hex(value: int) -> str:
    """Hex of a non-negative integer as a signed big-endian byte string would print it."""
    text = format(value, "x")
    if len(text) % 2:
        text = "0" + text
    if text[0] in "89abcdef":
        text = "00" + text
    return text


def _digest(*hex_parts: str) -> int:
    return int(hashlib.sha256(bytes.fromhex("".join(hex_parts))).hexdigest(), 16)


_MULTIPLIER = _digest(_signed_hex(_MODULUS), _signed_hex(_GENERATOR))


def _claim_time() -> str:
    """UTC time as the verifier expects it, the day of month without a leading zero."""
    now = time.gmtime()
    return (f"{_DAYS[now.tm_wday]} {_MONTHS[now.tm_mon - 1]} {now.tm_mday} "
            f"{now.tm_hour:02d}:{now.tm_min:02d}:{now.tm_sec:02d} UTC {now.tm_year}")


def _verifier_answer(pool_id: str, params: dict, password: str, private: int) -> dict:
    """The PASSWORD_VERIFIER challenge responses a client holding ``password`` computes."""
    pool_label = pool_id.split("_", 1)[1]
    srp_user = params["USER_ID_FOR_SRP"]
    public_a = pow(_GENERATOR, private, _MODULUS)
    public_b = int(params["SRP_B"], 16)
    scramble = _digest(_signed_hex(public_a), _signed_hex(public_b))
    identity = hashlib.sha256(f"{pool_label}{srp_user}:{password}".encode()).hexdigest()
    exponent = _digest(_signed_hex(int(params["SALT"], 16)), identity)
    base = (public_b - _MULTIPLIER * pow(_GENERATOR, exponent, _MODULUS)) % _MODULUS
    shared = pow(base, private + scramble * exponent, _MODULUS)
    extract = hmac.new(bytes.fromhex(_signed_hex(scramble)), bytes.fromhex(_signed_hex(shared)),
                       hashlib.sha256).digest()
    key = hmac.new(extract, b"Caldera Derived Key\x01", hashlib.sha256).digest()[:16]
    stamp = _claim_time()
    message = (pool_label.encode() + srp_user.encode()
               + base64.b64decode(params["SECRET_BLOCK"]) + stamp.encode())
    proof = base64.b64encode(hmac.new(key, message, hashlib.sha256).digest()).decode()
    return {"USERNAME": srp_user, "PASSWORD_CLAIM_SECRET_BLOCK": params["SECRET_BLOCK"],
            "PASSWORD_CLAIM_SIGNATURE": proof, "TIMESTAMP": stamp}


def _sign_in_srp(idp, pool_id: str, client_id: str, username: str, password: str) -> dict:
    """USER_SRP_AUTH, then the PASSWORD_VERIFIER answer computed from ``password``."""
    private = secrets.randbelow(_MODULUS - 2) + 1
    start = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_SRP_AUTH",
        AuthParameters={"USERNAME": username,
                        "SRP_A": format(pow(_GENERATOR, private, _MODULUS), "x")})
    assert start.get("ChallengeName") == "PASSWORD_VERIFIER", (
        f"USER_SRP_AUTH opened with {start.get('ChallengeName')!r}, not PASSWORD_VERIFIER")
    # the challenge state travels in SECRET_BLOCK; this challenge carries no Session
    return idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="PASSWORD_VERIFIER",
        ChallengeResponses=_verifier_answer(pool_id, start["ChallengeParameters"], password,
                                            private))


def _totp(seed: str, window: int) -> str:
    """The six-digit HMAC-SHA1 code of a base32 ``seed`` for 30-second ``window``."""
    key = base64.b32decode(seed + "=" * (-len(seed) % 8), casefold=True)
    mac = hmac.new(key, struct.pack(">Q", window), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    return f"{(struct.unpack('>I', mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def _next_window(after: int) -> int:
    """Wait for the first 30-second TOTP window later than ``after``; a code is used once."""
    # fixed-wait: a TOTP code is accepted once, so the next answer needs the next 30-second window
    while int(time.time()) // 30 <= after:
        time.sleep(1)
    return int(time.time()) // 30


def _gone_ok(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With TOTP MFA required, a correct SRP PASSWORD_VERIFIER answer for an unenrolled user leads
    to MFA_SETUP; enrolling a TOTP through that session issues tokens, and the next SRP sign-in
    asks for SOFTWARE_TOKEN_MFA and completes with a later TOTP code.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa-totp.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-authentication-flow-methods.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-srpmfa-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id)))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="ON",
        SoftwareTokenMfaConfiguration={"Enabled": True})
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="srp-totp-app",
        ExplicitAuthFlows=["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id)))

    member = ctx.unique_name("totp-srp-")
    secret = "Srp-Mfa-" + secrets.token_hex(6) + "#"
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    ctx.on_cleanup(_gone_ok(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=member)))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=member, Password=secret, Permanent=True)

    setup = _sign_in_srp(idp, pool_id, client_id, member, secret)
    assert setup.get("ChallengeName") == "MFA_SETUP", (
        f"the verified SRP answer for an unenrolled user led to {setup.get('ChallengeName')!r}")
    assert "AuthenticationResult" not in setup, "tokens were issued before any MFA factor existed"

    bound = idp.associate_software_token(Session=setup["Session"])
    seed = bound["SecretCode"]
    window = int(time.time()) // 30
    try:
        checked = idp.verify_software_token(
            Session=bound["Session"], UserCode=_totp(seed, window), FriendlyDeviceName="srp-app")
    except ClientError as exc:
        # a code drawn as its window closed: one more try in the following window
        if exc.response["Error"]["Code"] != "CodeMismatchException":
            raise
        window = _next_window(window)
        checked = idp.verify_software_token(
            Session=bound["Session"], UserCode=_totp(seed, window), FriendlyDeviceName="srp-app")
    assert checked["Status"] == "SUCCESS", f"VerifySoftwareToken answered {checked['Status']!r}"

    enrolled = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="MFA_SETUP", Session=checked["Session"],
        ChallengeResponses={"USERNAME": member})
    first_tokens = enrolled.get("AuthenticationResult", {})
    assert {"AccessToken", "IdToken", "RefreshToken"} <= set(first_tokens), (
        f"answering MFA_SETUP returned {sorted(enrolled)!r}, not all three tokens")
    assert idp.get_user(AccessToken=first_tokens["AccessToken"])["Username"] == member, (
        "the MFA_SETUP access token does not resolve to the enrolled member")

    second = _sign_in_srp(idp, pool_id, client_id, member, secret)
    assert second.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"the next SRP sign-in led to {second.get('ChallengeName')!r}, not SOFTWARE_TOKEN_MFA")
    window = _next_window(window)
    final = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="SOFTWARE_TOKEN_MFA", Session=second["Session"],
        ChallengeResponses={"USERNAME": member, "SOFTWARE_TOKEN_MFA_CODE": _totp(seed, window)})
    later_tokens = final.get("AuthenticationResult", {})
    assert "AccessToken" in later_tokens, (
        f"the TOTP answer to SOFTWARE_TOKEN_MFA returned {sorted(final)!r}, not tokens")
    assert idp.get_user(AccessToken=later_tokens["AccessToken"])["Username"] == member, (
        "the TOTP-completed access token does not resolve to the enrolled member")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
