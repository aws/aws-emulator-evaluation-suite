"""refarch-cog-recovery-priority-above-range-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-cog-recovery-priority-above-range-rejected"
GROUP = "account-recovery-config"
SERVICES = ["cognito-idp"]

_existing: set = set()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A recovery priority of 3 is rejected with InvalidParameterException naming the constraint,
    while priority 2 -- the top of the two-mechanism range -- is accepted.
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
            {"Priority": 3, "Name": "verified_email"}]},
    ))
    assert code == "InvalidParameterException", (
        f"a priority above the declared range must be rejected with InvalidParameterException; got "
        f"{code!r}"
    )
    message = _error_message(lambda: cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-recovery-pool-"),
        UserPoolTags={"sim2real": CHECK},
        UsernameAttributes=["email"], AutoVerifiedAttributes=["email"],
        AccountRecoverySetting={"RecoveryMechanisms": [
            {"Priority": 3, "Name": "verified_email"}]},
    ))
    expected = (
        "1 validation error detected: Value '3' at "
        "'accountRecoverySetting.recoveryMechanisms.1.member.priority' failed to satisfy "
        "constraint: Member must have value less than or equal to 2"
    )
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    created = [p for p in _find_pools_named(ctx, "sim2real-recovery-pool-")
               if p["Id"] not in _existing]
    assert created == [], (
        f"the rejected CreateUserPool must not have created a pool; found {created!r}"
    )

    # POSITIVE CONTROL at the boundary itself: 2 is inside the range, so the rejection is about the
    # value and not about a lone high-numbered mechanism being disallowed.
    pool_id = _create_user_pool(ctx, AccountRecoverySetting={
        "RecoveryMechanisms": [{"Priority": 2, "Name": "verified_email"}]})
    mechanisms = cog.describe_user_pool(
        UserPoolId=pool_id)["UserPool"]["AccountRecoverySetting"]["RecoveryMechanisms"]
    assert mechanisms == [{"Priority": 2, "Name": "verified_email"}], (
        f"priority 2 is the top of the range and must be accepted; got {mechanisms!r}"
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
