"""refarch-cog-admin-only-recovery-combined-with-email-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-cog-admin-only-recovery-combined-with-email-rejected"
GROUP = "account-recovery-config"
SERVICES = ["cognito-idp"]

# aws-cdk-lib's default AccountRecovery.PHONE_WITHOUT_MFA_AND_EMAIL; the raw API default is the
# reverse order.
_UPSTREAM_RECOVERY = [
    {"Priority": 1, "Name": "verified_phone_number"},
    {"Priority": 2, "Name": "verified_email"},
]

_ADMIN_ONLY_EXCLUSIVE = (
    "Invalid account recovery setting parameter. Account Recovery Setting cannot use admin_only "
    "setting with any other recovery mechanisms."
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """admin_only combined with any other recovery mechanism is rejected with
    InvalidParameterException and creates no pool; admin_only alone and the other two are accepted.
    """
    cog = ctx.client("cognito-idp")
    # Each rejected create carries its own unique name, so the effect-absent read below looks for
    # exactly those names and cannot be confused by a concurrent run's pools in this account.
    refused_names = []

    def _create_with(mechanisms):
        refused_names.append(ctx.unique_name("sim2real-recovery-pool-"))
        return cog.create_user_pool(
            PoolName=refused_names[-1],
            UserPoolTags={"sim2real": CHECK},
            UsernameAttributes=["email"], AutoVerifiedAttributes=["email"],
            AccountRecoverySetting={"RecoveryMechanisms": mechanisms},
        )

    combined = [{"Priority": 1, "Name": "admin_only"},
                {"Priority": 2, "Name": "verified_email"}]
    # The message names the exclusivity rule, distinguishing this rejection from the
    # duplicate-priority and out-of-range ones that share its code.
    code, message = _error(lambda: _create_with(combined))
    assert (code, message) == ("InvalidParameterException", _ADMIN_ONLY_EXCLUSIVE), (
        f"admin_only combined with another mechanism must be rejected with "
        f"InvalidParameterException {_ADMIN_ONLY_EXCLUSIVE!r}; got {code!r}: {message!r}"
    )
    # The exclusivity is not an artefact of admin_only having to be priority 1.
    reversed_code, reversed_message = _error(lambda: _create_with(
        [{"Priority": 1, "Name": "verified_email"},
         {"Priority": 2, "Name": "admin_only"}]))
    assert (reversed_code, reversed_message) == ("InvalidParameterException", _ADMIN_ONLY_EXCLUSIVE), (
        f"admin_only at priority 2 must be rejected just the same ({_ADMIN_ONLY_EXCLUSIVE!r}); "
        f"got {reversed_code!r}: {reversed_message!r}"
    )

    created = [p for p in _find_pools_named(ctx, "sim2real-recovery-pool-")
               if p["Name"] in refused_names]
    assert created == [], (
        f"neither rejected CreateUserPool may have created a pool; found {created!r}"
    )

    # Positive controls place the rejection on the combination rather than on either operand.
    alone = _create_user_pool(ctx, AccountRecoverySetting={
        "RecoveryMechanisms": [{"Priority": 1, "Name": "admin_only"}]})
    alone_mechanisms = cog.describe_user_pool(
        UserPoolId=alone)["UserPool"]["AccountRecoverySetting"]["RecoveryMechanisms"]
    assert alone_mechanisms == [{"Priority": 1, "Name": "admin_only"}], (
        f"admin_only alone is valid; got {alone_mechanisms!r}"
    )
    pair = _create_user_pool(ctx, AccountRecoverySetting={
        "RecoveryMechanisms": [dict(m) for m in _UPSTREAM_RECOVERY]})
    pair_mechanisms = cog.describe_user_pool(
        UserPoolId=pair)["UserPool"]["AccountRecoverySetting"]["RecoveryMechanisms"]
    assert pair_mechanisms == _UPSTREAM_RECOVERY, (
        f"two non-admin_only mechanisms are valid together; got {pair_mechanisms!r}"
    )


def _create_user_pool(ctx, **extra):
    """An email-alias, admin-create-only pool; `extra` overrides or adds members.

    SmsConfiguration is deliberately never passed.
    """
    cog = ctx.client("cognito-idp")
    kwargs = {
        "PoolName": ctx.unique_name("sim2real-recovery-pool-"),
        "UserPoolTags": {"sim2real": CHECK},
        "UsernameAttributes": ["email"],
        "AutoVerifiedAttributes": ["email"],
        "AdminCreateUserConfig": {"AllowAdminCreateUserOnly": True},
    }
    kwargs.update(extra)
    pool_id = cog.create_user_pool(**kwargs)["UserPool"]["Id"]
    ctx.on_cleanup(lambda: cog.delete_user_pool(UserPoolId=pool_id))
    return pool_id


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises AssertionError if the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _find_pools_named(ctx, prefix) -> list:
    """Every user pool whose name starts with `prefix`.

    ListUserPools has no paginator in botocore, so the NextToken loop is hand-rolled.
    """
    cog = ctx.client("cognito-idp")
    pools = []
    token = None
    while True:
        kwargs = {"MaxResults": 60}
        if token:
            kwargs["NextToken"] = token
        resp = cog.list_user_pools(**kwargs)
        pools.extend(p for p in resp["UserPools"] if p["Name"].startswith(prefix))
        token = resp.get("NextToken")
        if not token:
            return pools


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
