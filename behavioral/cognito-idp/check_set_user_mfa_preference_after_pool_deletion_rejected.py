"""set-user-mfa-preference-after-pool-deletion-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-user-mfa-preference-after-pool-deletion-rejected"
GROUP = "rejection"
SERVICES = ["cognito-idp"]

_SECRET = "Mfa-Pref9!Granite"
_TOTP_OFF = {"Enabled": False, "PreferredMfa": False}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(fn) -> tuple:
    """(Code, Message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_pool(cog, pool_id: str):
    """Teardown deleting the pool; a pool that is already gone is not a failure."""

    def undo() -> None:
        try:
            cog.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _wait_gone(cog, pool_id: str, budget_s: float) -> tuple:
    """DescribeUserPool until it is refused; return that refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            cog.describe_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() >= deadline:
            raise AssertionError(f"the deleted pool was still readable after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An access token whose user pool has been deleted can no longer set MFA preferences:
    SetUserMFAPreference answers ResourceNotFoundException naming the pool it worked on before.
    """
    cog = ctx.client("cognito-idp")
    budget = max(20.0, min(90.0, _time_left(ctx) - 60.0))

    pool_id = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mfapref-pool-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(cog, pool_id))

    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-mfapref-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    user = ctx.unique_name("sim2real-mfapref-user-")
    cog.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    cog.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_SECRET,
                                Permanent=True)
    token = cog.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _SECRET},
    )["AuthenticationResult"]["AccessToken"]

    cog.set_user_mfa_preference(AccessToken=token, SoftwareTokenMfaSettings=_TOTP_OFF)
    me = cog.get_user(AccessToken=token)
    assert me["Username"] == user, f"the token resolves to {me['Username']!r}, expected {user!r}"
    assert me.get("UserMFASettingList", []) == [], (
        f"no MFA factor was activated, yet the user lists {me.get('UserMFASettingList')!r}"
    )

    cog.delete_user_pool(UserPoolId=pool_id)
    missing = ("ResourceNotFoundException", f"User pool {pool_id} does not exist.")
    gone = _wait_gone(cog, pool_id, budget)
    assert gone == missing, f"reading the deleted pool answered {gone!r}"

    got = _refusal(lambda: cog.set_user_mfa_preference(AccessToken=token,
                                                       SoftwareTokenMfaSettings=_TOTP_OFF))
    assert got == missing, f"SetUserMFAPreference with the dead pool's token answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
