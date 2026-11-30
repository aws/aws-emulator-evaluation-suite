"""mfa-setup-session-answered-as-software-token-challenge-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mfa-setup-session-answered-as-software-token-challenge-rejected"
GROUP = "mfa"
SERVICES = ["cognito-idp"]

_PASSWORD = "Jw5$eLp9!cXd3m"


def _gone_ok(undo, *codes: str):
    """Cleanup that treats only ``codes`` as already deleted and raises on anything else."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is an assertion failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _six_digits(secret_b32: str) -> str:
    """RFC 6238 code (HMAC-SHA1, 30 s step) for the current time."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    at = digest[-1] & 0x0F
    return f"{(struct.unpack('>I', digest[at:at + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def _sign_in(idp, client_id: str, username: str) -> dict:
    return idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An MFA_SETUP session answered as a SOFTWARE_TOKEN_MFA challenge is refused with
    CodeMismatchException and enrols nothing; the same session then completes TOTP setup.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mfasetup-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="enrol",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="ON",
    )

    username = "needs-enrolment"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True
    )

    started = _sign_in(idp, client_id, username)
    assert started.get("ChallengeName") == "MFA_SETUP", (
        f"an unenrolled user in a TOTP-required pool should get MFA_SETUP, "
        f"got {started.get('ChallengeName')!r}"
    )
    assert "AuthenticationResult" not in started, "tokens were issued before MFA setup"

    got = _refusal(
        lambda: idp.respond_to_auth_challenge(
            ClientId=client_id,
            ChallengeName="SOFTWARE_TOKEN_MFA",
            Session=started["Session"],
            ChallengeResponses={"USERNAME": username, "SOFTWARE_TOKEN_MFA_CODE": "000000"},
        )
    )
    want = ("CodeMismatchException", "Invalid code or auth state for the user.")
    assert got == want, f"expected {want!r} for the wrong challenge name, got {got!r}"

    still = _sign_in(idp, client_id, username).get("ChallengeName")
    assert still == "MFA_SETUP", (
        f"after the refused answer a new sign-in should still need MFA_SETUP, got {still!r}"
    )

    associated = idp.associate_software_token(Session=started["Session"])
    verified = idp.verify_software_token(
        Session=associated["Session"], UserCode=_six_digits(associated["SecretCode"])
    )
    assert verified["Status"] == "SUCCESS", f"VerifySoftwareToken answered {verified['Status']!r}"
    done = idp.respond_to_auth_challenge(
        ClientId=client_id,
        ChallengeName="MFA_SETUP",
        Session=verified["Session"],
        ChallengeResponses={"USERNAME": username},
    )
    access = done.get("AuthenticationResult", {}).get("AccessToken")
    assert access, f"completing MFA_SETUP issued no access token: {sorted(done)!r}"
    assert idp.get_user(AccessToken=access)["Username"] == username, (
        "the token from MFA setup does not belong to the enrolling user"
    )

    enrolled = _sign_in(idp, client_id, username).get("ChallengeName")
    assert enrolled == "SOFTWARE_TOKEN_MFA", (
        f"after setup a new sign-in should be challenged for SOFTWARE_TOKEN_MFA, got {enrolled!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
