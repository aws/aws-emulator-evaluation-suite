"""get-user-auth-factors-token-of-deleted-pool-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-user-auth-factors-token-of-deleted-pool-rejected"
GROUP = "negative-classes"
SERVICES = ["cognito-idp"]

_SECRET = "Lm8$kWq3!zNc7pYd"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _await_refusal(call, expected, budget_s: float):
    """Re-issue ``call`` every 2 s until it is refused with ``expected`` (code, message) or the
    budget runs out; a success counts as not yet. Returns the last answer seen."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            seen = ("accepted", sorted(k for k in call() if k != "ResponseMetadata"))
        except ClientError as exc:
            err = exc.response.get("Error", {})
            seen = (err.get("Code"), err.get("Message"))
        if seen == expected or time.monotonic() >= deadline:
            return seen
        time.sleep(2)


def _drop(undo, gone_code):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise

    return run_undo


def _pool_with_signed_in_user(ctx, idp, label: str):
    """A fresh pool, app client and confirmed user; returns (pool id, username, access token)."""
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name(f"sim2real-factors-{label}-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=f"factors-{label}",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = f"member-{label}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_SECRET,
                                Permanent=True)
    answer = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _SECRET},
    )
    assert "AuthenticationResult" in answer, f"sign-in to the {label} pool answered {answer!r}"
    return pool_id, username, answer["AuthenticationResult"]["AccessToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once its user pool is deleted, an access token that GetUserAuthFactors honoured is refused
    with ResourceNotFoundException naming the pool, while a token from a live pool still reads.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_GetUserAuthFactors.html
    """
    idp = ctx.client("cognito-idp")
    doomed_pool, doomed_user, doomed_token = _pool_with_signed_in_user(ctx, idp, "doomed")
    kept_pool, kept_user, kept_token = _pool_with_signed_in_user(ctx, idp, "kept")

    for token, user in ((doomed_token, doomed_user), (kept_token, kept_user)):
        factors = idp.get_user_auth_factors(AccessToken=token)
        assert factors["Username"] == user, f"factors named {factors['Username']!r}, not {user!r}"
        assert factors.get("ConfiguredUserAuthFactors") == ["PASSWORD"], (
            f"a password-only user reported factors {factors.get('ConfiguredUserAuthFactors')!r}"
        )

    idp.delete_user_pool(UserPoolId=doomed_pool)
    missing = ("ResourceNotFoundException", f"User pool {doomed_pool} does not exist.")
    # The delete may take a moment to reach every reader, so each read is polled to the refusal.
    described = _await_refusal(lambda: idp.describe_user_pool(UserPoolId=doomed_pool), missing,
                               max(10.0, min(60.0, _time_left(ctx) - 90.0)))
    assert described == missing, f"DescribeUserPool on the deleted pool answered {described!r}"

    got = _await_refusal(lambda: idp.get_user_auth_factors(AccessToken=doomed_token), missing,
                         max(10.0, min(60.0, _time_left(ctx) - 60.0)))
    assert got == missing, (
        f"GetUserAuthFactors with the deleted pool's token answered {got!r}, expected {missing!r}"
    )

    live = idp.get_user_auth_factors(AccessToken=kept_token)
    assert live["Username"] == kept_user, (
        f"the live pool's token read factors for {live['Username']!r}, expected {kept_user!r}"
    )
    assert idp.describe_user_pool(UserPoolId=kept_pool)["UserPool"]["Id"] == kept_pool, (
        "the live pool is no longer described under its own id"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
