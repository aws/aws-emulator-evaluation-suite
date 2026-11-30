"""refarch-cog-recovery-priority-order-round-trips."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-cog-recovery-priority-order-round-trips"
GROUP = "account-recovery-config"
SERVICES = ["cognito-idp"]

# Declared array order disagrees with ascending Priority: index 0 carries Priority 2
# (verified_email), index 1 carries Priority 1 (verified_phone_number). This isolates whether a
# mechanism is keyed to the Priority it was given or merely echoed at the array position it was
# sent in.
_OUT_OF_ORDER_DECLARATION = [
    {"Priority": 2, "Name": "verified_email"},
    {"Priority": 1, "Name": "verified_phone_number"},
]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeUserPool returns AccountRecoverySetting.RecoveryMechanisms in the exact array order
    CreateUserPool declared it, even when that order disagrees with ascending Priority -- the
    service never re-sorts the list to canonical priority order.
    """
    cog = ctx.client("cognito-idp")
    pool_id = _create_user_pool(ctx, AccountRecoverySetting={
        "RecoveryMechanisms": [dict(m) for m in _OUT_OF_ORDER_DECLARATION]})

    pool = cog.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    setting = pool.get("AccountRecoverySetting")
    assert isinstance(setting, dict), (
        f"AccountRecoverySetting must come back as a map holding RecoveryMechanisms; got "
        f"{setting!r}"
    )
    mechanisms = setting.get("RecoveryMechanisms")
    # Cardinality before content: a derivation over an empty list must not read as a pass.
    assert isinstance(mechanisms, list) and len(mechanisms) == 2, (
        f"two mechanisms were declared, so two must come back as a LIST; got {mechanisms!r}"
    )

    # Each mechanism keeps the Priority it was declared with, independent of array position.
    by_name = {m["Name"]: m["Priority"] for m in mechanisms}
    assert by_name == {"verified_email": 2, "verified_phone_number": 1}, (
        f"a mechanism's Priority is keyed to its Name, not to the position it was sent in; "
        f"declared {_OUT_OF_ORDER_DECLARATION!r} and got {mechanisms!r}"
    )
    # Asserted separately from the content check above so a failure says WHICH property broke: the
    # response array keeps the declared order verbatim -- it is never canonicalised to ascending
    # Priority.
    assert mechanisms == _OUT_OF_ORDER_DECLARATION, (
        f"the array must come back in the exact order it was declared, not re-sorted by Priority; "
        f"declared {_OUT_OF_ORDER_DECLARATION!r} and got {mechanisms!r}"
    )
    # Each map carries exactly the two members the model declares -- an emulator that decorated them
    # with a derived "Enabled" or "DeliveryMedium" would make an auditor read a claim AWS never makes.
    for mech in mechanisms:
        assert set(mech) == {"Priority", "Name"}, (
            f"a recovery mechanism has exactly Priority and Name; got {sorted(mech)!r} in {mech!r}"
        )

    # The pool's other members round-trip in the same call.
    assert pool.get("AutoVerifiedAttributes") == ["email"], (
        f"AutoVerifiedAttributes should round-trip as ['email']; got "
        f"{pool.get('AutoVerifiedAttributes')!r}"
    )
    assert pool.get("UsernameAttributes") == ["email"], (
        f"UsernameAttributes should round-trip as ['email']; got {pool.get('UsernameAttributes')!r}"
    )


def _create_user_pool(ctx, **extra):
    """An email-alias, admin-create-only pool. `extra` overrides or adds members."""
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
