"""srp-password-claim-after-mid-sign-in-admin-reset-rejected."""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "srp-password-claim-after-mid-sign-in-admin-reset-rejected"
GROUP = "srp-sign-in"
SERVICES = ["cognito-idp"]

# RFC 5054 / RFC 3526 3072-bit group, generator 2.
_PRIME = int(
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
_GEN = 2
_SECRET = "Srp-Lighthouse-77-q"
_MAILBOX = "success@simulator.amazonses.com"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; an answer instead fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused, it answered {answer!r}")


def _pad(value: int) -> str:
    """Even-length hex, with a 00 prefix when the top bit is set, as SRP hashes big integers."""
    out = format(value, "x")
    if len(out) % 2:
        return "0" + out
    return "00" + out if out[0] in "89abcdef" else out


def _sha_int(hex_text: str) -> int:
    return int(hashlib.sha256(bytes.fromhex(hex_text)).hexdigest(), 16)


class _SrpClient:
    """One SRP-6a session: a fixed private value per user, so a run is reproducible."""

    def __init__(self, label: str) -> None:
        self.small_a = int(hashlib.sha512(f"srp-private:{label}".encode()).hexdigest(), 16) % _PRIME
        self.big_a = pow(_GEN, self.small_a, _PRIME)

    def claim(self, pool_id: str, params: dict, password: str) -> dict:
        """The PASSWORD_VERIFIER answer for ``password`` against the challenge ``params``."""
        user_id = params["USER_ID_FOR_SRP"]
        big_b = int(params["SRP_B"], 16)
        salt = int(params["SALT"], 16)
        k = _sha_int("00" + format(_PRIME, "X") + "0" + format(_GEN, "x"))
        u = _sha_int(_pad(self.big_a) + _pad(big_b))
        pool_part = pool_id.split("_", 1)[1]
        inner = hashlib.sha256(f"{pool_part}{user_id}:{password}".encode()).hexdigest()
        x = _sha_int(_pad(salt) + inner)
        base = (big_b - k * pow(_GEN, x, _PRIME)) % _PRIME
        shared = pow(base, self.small_a + u * x, _PRIME)
        prk = hmac.new(bytes.fromhex(_pad(u)), bytes.fromhex(_pad(shared)), hashlib.sha256).digest()
        key = hmac.new(prk, b"Caldera Derived Key\x01", hashlib.sha256).digest()[:16]
        now = datetime.datetime.now(datetime.timezone.utc)
        stamp = now.strftime("%a %b ") + str(now.day) + now.strftime(" %H:%M:%S UTC %Y")
        block = params["SECRET_BLOCK"]
        msg = pool_part.encode() + user_id.encode() + base64.b64decode(block) + stamp.encode()
        signature = base64.b64encode(hmac.new(key, msg, hashlib.sha256).digest()).decode()
        return {
            "USERNAME": user_id,
            "PASSWORD_CLAIM_SECRET_BLOCK": block,
            "PASSWORD_CLAIM_SIGNATURE": signature,
            "TIMESTAMP": stamp,
        }


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An SRP sign-in opened before an administrator resets the password cannot be finished: a
    correct PASSWORD_VERIFIER answer gives PasswordResetRequiredException; a sibling's gets tokens.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-srpreset-"),
        Policies={"PasswordPolicy": {"MinimumLength": 8}},
        AccountRecoverySetting={"RecoveryMechanisms": [{"Priority": 1, "Name": "verified_email"}]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="srp-app",
        ExplicitAuthFlows=["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    reset_user, sibling = "nadia.okafor", "tomas.lind"
    for name in (reset_user, sibling):
        idp.admin_create_user(
            UserPoolId=pool_id,
            Username=name,
            MessageAction="SUPPRESS",
            UserAttributes=[
                {"Name": "email", "Value": _MAILBOX},
                {"Name": "email_verified", "Value": "true"},
            ],
        )
        ctx.on_cleanup(_teardown(
            lambda n=name: idp.admin_delete_user(UserPoolId=pool_id, Username=n),
            "UserNotFoundException", "ResourceNotFoundException",
        ))
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=_SECRET, Permanent=True)

    def open_srp(name: str, srp: _SrpClient):
        opened = idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="USER_SRP_AUTH",
            AuthParameters={"USERNAME": name, "SRP_A": format(srp.big_a, "x")},
        )
        assert opened.get("ChallengeName") == "PASSWORD_VERIFIER", (
            f"USER_SRP_AUTH opened {opened.get('ChallengeName')!r}, expected PASSWORD_VERIFIER"
        )
        # the PASSWORD_VERIFIER challenge carries its state in SECRET_BLOCK, a Session only if sent
        return opened.get("Session"), opened["ChallengeParameters"]

    def answer(srp: _SrpClient, session, params: dict):
        extra = {"Session": session} if session else {}
        return lambda: idp.admin_respond_to_auth_challenge(
            UserPoolId=pool_id,
            ClientId=client_id,
            ChallengeName="PASSWORD_VERIFIER",
            ChallengeResponses=srp.claim(pool_id, params, _SECRET),
            **extra,
        )

    reset_srp, sibling_srp = _SrpClient(reset_user), _SrpClient(sibling)
    reset_session, reset_params = open_srp(reset_user, reset_srp)
    sibling_session, sibling_params = open_srp(sibling, sibling_srp)

    idp.admin_reset_user_password(UserPoolId=pool_id, Username=reset_user)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=reset_user)["UserStatus"]
    assert status == "RESET_REQUIRED", f"after the administrator reset the user is {status!r}"

    got = _refused(answer(reset_srp, reset_session, reset_params))
    want = ("PasswordResetRequiredException", "Password reset required for the user")
    assert got == want, f"the PASSWORD_VERIFIER answer for a RESET_REQUIRED user gave {got!r}, expected {want!r}"
    status = idp.admin_get_user(UserPoolId=pool_id, Username=reset_user)["UserStatus"]
    assert status == "RESET_REQUIRED", f"the refused answer moved the user to {status!r}"

    # control: the sibling's identically computed answer in the same pool issues tokens
    done = answer(sibling_srp, sibling_session, sibling_params)()
    who = idp.get_user(AccessToken=done["AuthenticationResult"]["AccessToken"])["Username"]
    assert who == sibling, f"the sibling's SRP tokens resolved to {who!r}"

    # restore: a permanent password lets a new SRP sign-in finish for the reset user
    idp.admin_set_user_password(UserPoolId=pool_id, Username=reset_user, Password=_SECRET, Permanent=True)
    again_srp = _SrpClient(reset_user + ":again")
    session, params = open_srp(reset_user, again_srp)
    restored = answer(again_srp, session, params)()
    who = idp.get_user(AccessToken=restored["AuthenticationResult"]["AccessToken"])["Username"]
    assert who == reset_user, f"after the restore the SRP tokens resolved to {who!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
