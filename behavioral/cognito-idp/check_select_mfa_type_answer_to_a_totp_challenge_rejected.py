"""select-mfa-type-answer-to-a-totp-challenge-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "select-mfa-type-answer-to-a-totp-challenge-rejected"
GROUP = "auth-challenges"
SERVICES = ["cognito-idp"]

_STANDING = "Standing-Pass-2468"
_MISMATCH = ("NotAuthorizedException", "The chosen MFA method cannnot be triggered.")
_SPENT = ("NotAuthorizedException", "Invalid session for the user, session can only be used once.")


def _gone_ok(undo, *absent: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent:
                return
            raise

    return call


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(outcome)!r}")


def _step() -> int:
    return int(time.time()) // 30


def _totp(secret_b32: str, step: int) -> str:
    """RFC 6238 six-digit SHA-1 code for ``step``."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _next_step_after(used: int, budget_s: float = 35.0) -> int:
    """Wait until the 30-second TOTP step moves past ``used``, so the enrollment code is not presented again."""
    deadline = time.monotonic() + budget_s
    while _step() <= used:
        if time.monotonic() > deadline:
            raise AssertionError(f"the TOTP step did not advance within {budget_s}s")
        time.sleep(1)
    return _step()


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A user whose only MFA is a software token gets SOFTWARE_TOKEN_MFA; answering it as SELECT_MFA_TYPE
    is refused and spends the Session, so a valid code there fails too, while a fresh sign-in completes.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa-totp.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-totp-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-totp-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    username = ctx.unique_name("holder-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_gone_ok(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_STANDING, Permanent=True)

    def sign_in() -> dict:
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": _STANDING},
        )

    access = sign_in()["AuthenticationResult"]["AccessToken"]
    secret = idp.associate_software_token(AccessToken=access)["SecretCode"]
    used = _step()
    verified = idp.verify_software_token(AccessToken=access, UserCode=_totp(secret, used))
    assert verified["Status"] == "SUCCESS", f"VerifySoftwareToken status is {verified['Status']!r}"
    idp.set_user_mfa_preference(
        AccessToken=access, SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True}
    )

    challenged = sign_in()
    assert challenged.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"a TOTP-enrolled sign-in returned {challenged.get('ChallengeName')!r}"
    )
    assert "AuthenticationResult" not in challenged, "tokens were issued before the MFA answer"
    session = challenged["Session"]

    got = _refusal(lambda: idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="SELECT_MFA_TYPE", Session=session,
        ChallengeResponses={"USERNAME": username, "ANSWER": "SOFTWARE_TOKEN_MFA"},
    ))
    assert got == _MISMATCH, f"a SELECT_MFA_TYPE answer gave {got!r}, expected {_MISMATCH!r}"

    def answer_code(token: str, step: int) -> dict:
        return idp.respond_to_auth_challenge(
            ClientId=client_id, ChallengeName="SOFTWARE_TOKEN_MFA", Session=token,
            ChallengeResponses={"USERNAME": username, "SOFTWARE_TOKEN_MFA_CODE": _totp(secret, step)},
        )

    fresh_step = _next_step_after(used)
    replay = _refusal(lambda: answer_code(session, fresh_step))
    assert replay == _SPENT, f"a valid code on the refused Session gave {replay!r}, expected {_SPENT!r}"

    again = sign_in()
    assert again.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"a fresh sign-in after the refusal returned {again.get('ChallengeName')!r}"
    )
    finished = answer_code(again["Session"], fresh_step)
    assert "ChallengeName" not in finished, f"the authenticator code led to {finished.get('ChallengeName')!r}"
    me = idp.get_user(AccessToken=finished["AuthenticationResult"]["AccessToken"])
    assert me["Username"] == username, f"the access token resolves to {me['Username']!r}"
    assert me.get("PreferredMfaSetting") == "SOFTWARE_TOKEN_MFA", (
        f"PreferredMfaSetting is {me.get('PreferredMfaSetting')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
