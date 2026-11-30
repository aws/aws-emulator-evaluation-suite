"""refarch-cog-unknown-recovery-mechanism-name-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-cog-unknown-recovery-mechanism-name-rejected"
GROUP = "account-recovery-config"
SERVICES = ["cognito-idp"]

_existing: set = set()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A recovery mechanism name outside the enum is rejected with the exact enum-constraint
    message, case-sensitively, while the three declared names are all accepted and round-trip.
    """
    cog = ctx.client("cognito-idp")
    # The pools that existed BEFORE any rejected call, so the effect-absent assertions
    # below cannot be confused by another run's leftovers in this shared account.
    global _existing
    _existing = {p["Id"] for p in _find_pools_named(ctx, "sim2real-recovery-pool-")}

    def _create_with(name):
        return cog.create_user_pool(
            PoolName=ctx.unique_name("sim2real-recovery-pool-"),
            UserPoolTags={"sim2real": CHECK},
            UsernameAttributes=["email"], AutoVerifiedAttributes=["email"],
            AccountRecoverySetting={"RecoveryMechanisms": [{"Priority": 1, "Name": name}]},
        )

    def _expected_message(value):
        return (
            f"1 validation error detected: Value '{value}' at "
            "'accountRecoverySetting.recoveryMechanisms.1.member.name' failed to satisfy "
            "constraint: Member must satisfy enum value set: "
            "[verified_email, verified_phone_number, admin_only]"
        )

    code, message = _rejection(lambda: _create_with("verified_fax_number"))
    assert code == "InvalidParameterException", (
        f"an unknown mechanism name must be rejected with InvalidParameterException; got {code!r}"
    )
    expected = _expected_message("verified_fax_number")
    assert message == expected, f"expected the exact enum-constraint message {expected!r}, got {message!r}"

    # A near-miss spelling is rejected too: an emulator matching case-insensitively or on a prefix
    # would accept this while rejecting the obviously wrong name above.
    near_code, near_message = _rejection(lambda: _create_with("VERIFIED_EMAIL"))
    assert near_code == "InvalidParameterException", (
        f"the enum is case-sensitive, so the SDK-style spelling VERIFIED_EMAIL must be rejected; got "
        f"{near_code!r}"
    )
    expected_near = _expected_message("VERIFIED_EMAIL")
    assert near_message == expected_near, (
        f"expected the exact enum-constraint message {expected_near!r}, got {near_message!r}"
    )

    created = [p for p in _find_pools_named(ctx, "sim2real-recovery-pool-")
               if p["Id"] not in _existing]
    assert created == [], (
        f"neither rejected CreateUserPool may have created a pool; found {created!r}"
    )

    # POSITIVE CONTROL: every name the enum does declare is accepted at the same call site.
    for permitted in ("verified_email", "verified_phone_number", "admin_only"):
        pool_id = _create_user_pool(ctx, AccountRecoverySetting={
            "RecoveryMechanisms": [{"Priority": 1, "Name": permitted}]})
        mechanisms = cog.describe_user_pool(
            UserPoolId=pool_id)["UserPool"]["AccountRecoverySetting"]["RecoveryMechanisms"]
        assert mechanisms == [{"Priority": 1, "Name": permitted}], (
            f"{permitted!r} is a declared enum member and must round-trip; got {mechanisms!r}"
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


def _rejection(fn) -> tuple:
    """The (Error.Code, Error.Message) fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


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
