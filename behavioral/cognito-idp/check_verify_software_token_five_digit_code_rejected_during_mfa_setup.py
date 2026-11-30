"""verify-software-token-five-digit-code-rejected-during-mfa-setup."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-software-token-five-digit-code-rejected-during-mfa-setup"
GROUP = "limits"
SERVICES = ["cognito-idp"]

_SECRET_WORD = "Wq7#nLp2Vz9!"
_STEP_S = 30
_MISMATCH = ("EnableSoftwareTokenMFAException", "CodeMismatchException")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, it answered keys {sorted(answer)!r}")


def _totp(secret: str, counter: int) -> str:
    """RFC 6238 code: HMAC-SHA1 over the 30-second counter, six decimal digits."""
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    start = mac[-1] & 0x0F
    number = struct.unpack(">I", mac[start:start + 4])[0] & 0x7FFFFFFF
    return str(number % 1_000_000).zfill(6)


def _verify_live_code(idp, secret: str, session: str, budget_s: float) -> dict:
    """Verify the current step's code, retrying in the next step if it ended in flight."""
    deadline = time.monotonic() + budget_s
    tried: set[int] = set()
    while True:
        counter = int(time.time()) // _STEP_S
        if counter not in tried:
            tried.add(counter)
            try:
                return idp.verify_software_token(Session=session, UserCode=_totp(secret, counter))
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in _MISMATCH or len(tried) >= 3:
                    raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"no six-digit code was accepted within {budget_s:.0f} s")
        time.sleep(1)


def _time_left(ctx, default: float = 120.0) -> float:
    """Seconds the check has left, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """During the MFA_SETUP sign-in challenge a five-digit TOTP code is refused at validation and
    enrols nothing; the same session then verifies the six-digit code and the sign-in completes.
    """
    idp = ctx.client("cognito-idp")
    unchecked = ctx.client("cognito-idp", config=Config(parameter_validation=False))

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-totpsetup-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="ON",
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="field-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = "mary.major"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_SECRET_WORD, Permanent=True
    )

    started = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _SECRET_WORD},
    )
    assert started.get("ChallengeName") == "MFA_SETUP", (
        f"sign-in under required TOTP MFA answered challenge {started.get('ChallengeName')!r}"
    )
    associated = idp.associate_software_token(Session=started["Session"])
    secret, session = associated["SecretCode"], associated["Session"]

    short = _totp(secret, int(time.time()) // _STEP_S)[:5]
    got = _refused(lambda: unchecked.verify_software_token(Session=session, UserCode=short))
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'userCode' failed to satisfy constraint: "
        "Member must have length greater than or equal to 6",
    ), f"a five-digit code answered {got!r}"

    before = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    assert "UserMFASettingList" not in before, (
        f"the refused code left MFA settings {before.get('UserMFASettingList')!r}"
    )

    verified = _verify_live_code(
        idp, secret, session, max(5.0, min(3 * _STEP_S, _time_left(ctx) - 30))
    )
    assert verified.get("Status") == "SUCCESS", (
        f"the six-digit code on the same session verified as {verified.get('Status')!r}"
    )
    finished = idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id,
        ClientId=client_id,
        ChallengeName="MFA_SETUP",
        ChallengeResponses={"USERNAME": username},
        Session=verified["Session"],
    )
    tokens = finished.get("AuthenticationResult") or {}
    assert "AccessToken" in tokens, (
        f"completing MFA_SETUP answered keys {sorted(finished)!r}, without an access token"
    )

    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == username, f"the new access token belongs to {me['Username']!r}"
    again = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _SECRET_WORD},
    )
    assert again.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"the next sign-in after enrolment answered challenge {again.get('ChallengeName')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
