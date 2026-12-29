"""associate-software-token-overlapping-calls-then-enrols."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-software-token-overlapping-calls-then-enrols"
GROUP = "mfa"
SERVICES = ["cognito-idp"]

_CALLERS = 8
_ROUNDS = 3
_BUSY = (
    "ConcurrentModificationException",
    "Only one request to update user MFA settings can be processed at a time.",
)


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


def _attempt(fn):
    """``("ok", SecretCode)`` when ``fn`` succeeds, else the ``(code, message)`` it was refused with."""
    try:
        return "ok", fn()["SecretCode"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _totp(secret_b32: str, step: int) -> str:
    """The RFC 6238 six-digit code for ``secret_b32`` at 30-second time step ``step``."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{value:06d}"


def _verify(idp, token: str, secret_b32: str):
    """VerifySoftwareToken with the current code; a code-step mismatch is retried once in a new step."""
    step = int(time.time() // 30)
    for attempt in range(2):
        try:
            return idp.verify_software_token(
                AccessToken=token, UserCode=_totp(secret_b32, step),
                FriendlyDeviceName="parallel-control",
            )["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EnableSoftwareTokenMFAException" or attempt:
                raise
        # The code may have straddled a step boundary: wait for the next step, then retry once.
        while int(time.time() // 30) == step:
            time.sleep(2.0)
        step = int(time.time() // 30)
    raise AssertionError("unreachable")


def _settled(read, ok, ctx, wanted_s: float = 60.0):
    """Re-read until ``ok(value)`` or the wait ends, then return the last value read."""
    left = ctx.time_left()
    end = time.monotonic() + (wanted_s if left is None else max(5.0, min(wanted_s, left - 30.0)))
    while True:
        value = read()
        if ok(value) or time.monotonic() > end:
            return value
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Overlapping AssociateSoftwareToken calls for one user: at least one returns a base32 secret,
    any refused carries only ConcurrentModificationException, and a later serial call enrols TOTP.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AssociateSoftwareToken.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-totp-race-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[A-Za-z0-9]+", pool_id), (
        f"CreateUserPool returned an Id of length {len(pool_id)} not shaped <region>_<suffix>"
    )
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="OPTIONAL",
        SoftwareTokenMfaConfiguration={"Enabled": True},
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="totp-race",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[A-Za-z0-9]+", client_id), (
        f"CreateUserPoolClient returned a ClientId of length {len(client_id)} that is not alphanumeric"
    )

    username = ctx.unique_name("member-")
    password = f"Pw1!{secrets.token_hex(8)}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)
    token = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["AccessToken"]
    assert isinstance(token, str) and token, "InitiateAuth returned an empty AccessToken"

    # Callers that overlap may be refused; whether a given burst overlaps is not guaranteed, so the
    # invariants graded are one winner per burst and the exact refusal for every loser.
    for _ in range(_ROUNDS):
        with ThreadPoolExecutor(max_workers=_CALLERS) as workers:
            outcomes = list(workers.map(
                lambda _i: _attempt(lambda: idp.associate_software_token(AccessToken=token)),
                range(_CALLERS),
            ))
        winners = [value for code, value in outcomes if code == "ok"]
        losers = [(code, value) for code, value in outcomes if code != "ok"]
        assert winners, f"no parallel AssociateSoftwareToken call succeeded; refusals {losers!r}"
        assert all(re.fullmatch(r"[A-Z2-7]{16,}", s) for s in winners), (
            f"a winning call returned a SecretCode that is not base32 of 16+ characters "
            f"(lengths {[len(s) for s in winners]!r})"
        )
        assert all(loser == _BUSY for loser in losers), (
            f"a parallel call was refused with something other than {_BUSY!r}: {losers!r}"
        )
        if losers:
            break

    secret = idp.associate_software_token(AccessToken=token)["SecretCode"]
    status = _verify(idp, token, secret)
    assert status == "SUCCESS", f"VerifySoftwareToken after the parallel calls answered {status!r}"
    idp.set_user_mfa_preference(
        AccessToken=token, SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True},
    )
    user = _settled(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=username),
                    lambda u: u.get("PreferredMfaSetting") is not None, ctx)
    assert user.get("UserMFASettingList") == ["SOFTWARE_TOKEN_MFA"], (
        f"after enrolment the user's MFA settings read {user.get('UserMFASettingList')!r}"
    )
    assert user.get("PreferredMfaSetting") == "SOFTWARE_TOKEN_MFA", (
        f"after enrolment the preferred MFA reads {user.get('PreferredMfaSetting')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
