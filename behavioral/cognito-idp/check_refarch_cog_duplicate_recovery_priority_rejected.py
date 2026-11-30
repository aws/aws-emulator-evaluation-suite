"""refarch-cog-duplicate-recovery-priority-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-cog-duplicate-recovery-priority-rejected"
GROUP = "account-recovery-config"
SERVICES = ["cognito-idp"]

# The pool sets no accountRecovery, so the phone-first ordering the task audits is
# aws-cdk-lib's OWN default (AccountRecovery.PHONE_WITHOUT_MFA_AND_EMAIL) -- and it is the REVERSE
# of the raw API's default.
_UPSTREAM_RECOVERY = [
    {"Priority": 1, "Name": "verified_phone_number"},
    {"Priority": 2, "Name": "verified_email"},
]

_DUPLICATE_PRIORITY_MESSAGE = (
    "Invalid account recovery setting parameter. Account Recovery Setting cannot have duplicate "
    "priorities or recovery mechanisms."
)

_existing: set = set()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Two recovery mechanisms sharing a priority are rejected with InvalidParameterException naming
    the duplicate-priority rule, while the same two mechanisms at distinct priorities are accepted
    and round-trip.
    """
    cog = ctx.client("cognito-idp")
    # The pools that existed BEFORE any rejected call, so the effect-absent assertions
    # below cannot be confused by another run's leftovers in this shared account.
    global _existing
    _existing = {p["Id"] for p in _find_pools_named(ctx, "sim2real-recovery-pool-")}

    code = _error_code(lambda: cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-recovery-pool-"),
        UserPoolTags={"sim2real": CHECK},
        UsernameAttributes=["email"], AutoVerifiedAttributes=["email"],
        AccountRecoverySetting={"RecoveryMechanisms": [
            {"Priority": 1, "Name": "verified_email"},
            {"Priority": 1, "Name": "verified_phone_number"},
        ]},
    ))
    assert code == "InvalidParameterException", (
        f"a duplicated priority must be rejected with InvalidParameterException; got {code!r}"
    )
    message = _error_message(lambda: cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-recovery-pool-"),
        UserPoolTags={"sim2real": CHECK},
        UsernameAttributes=["email"], AutoVerifiedAttributes=["email"],
        AccountRecoverySetting={"RecoveryMechanisms": [
            {"Priority": 1, "Name": "verified_email"},
            {"Priority": 1, "Name": "verified_phone_number"},
        ]},
    ))
    # The exact message names the RULE, which is what distinguishes this rejection from the
    # admin_only and out-of-range ones that share its error code.
    assert message == _DUPLICATE_PRIORITY_MESSAGE, (
        f"expected {_DUPLICATE_PRIORITY_MESSAGE!r}; got {message!r}"
    )

    # Effect absent: the rejected call created nothing.
    pools = _find_pools_named(ctx, "sim2real-recovery-pool-")
    created = [p for p in pools if p["Id"] not in _existing]
    assert created == [], (
        f"the rejected CreateUserPool must not have created a pool; found {created!r}"
    )

    # POSITIVE CONTROL: the same two mechanisms at distinct priorities are accepted, so the rejection
    # is attributable to the collision and not to the mechanisms or the pool shape.
    pool_id = _create_user_pool(ctx, AccountRecoverySetting={
        "RecoveryMechanisms": [dict(m) for m in _UPSTREAM_RECOVERY]})
    mechanisms = cog.describe_user_pool(
        UserPoolId=pool_id)["UserPool"]["AccountRecoverySetting"]["RecoveryMechanisms"]
    assert mechanisms == _UPSTREAM_RECOVERY, (
        f"the control pool with distinct priorities must be created and round-trip; got "
        f"{mechanisms!r}"
    )


def _create_user_pool(ctx, **extra):
    """A pool in the stack's shape. `extra` overrides or adds members.

    SmsConfiguration is deliberately never passed: its absence is the fact the audit turns
    on, and a factory that filled it in would make several checks here unfalsifiable.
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


def _error_code(fn) -> str:
    """The AWS error code fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _error_message(fn) -> str:
    """The AWS error MESSAGE fn() raises, for asserting which of several rules the service applied."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error message")


def _find_pools_named(ctx, prefix) -> list:
    """Every user pool whose name starts with `prefix`, paginated.

    Used by the negative cells to assert that a rejected CreateUserPool created nothing. ListUserPools
    has no paginator in botocore, so the NextToken loop is hand-rolled.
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
