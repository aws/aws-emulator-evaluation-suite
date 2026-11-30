"""refarch-cog-update-user-pool-replaces-recovery-mechanism-list."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-cog-update-user-pool-replaces-recovery-mechanism-list"
GROUP = "account-recovery-config"
SERVICES = ["cognito-idp"]

# The CDK source sets no accountRecovery, so the phone-first ordering is aws-cdk-lib's OWN default
# (AccountRecovery.PHONE_WITHOUT_MFA_AND_EMAIL), the REVERSE of the raw API's default.
_UPSTREAM_RECOVERY = [
    {"Priority": 1, "Name": "verified_phone_number"},
    {"Priority": 2, "Name": "verified_email"},
]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateUserPool replaces the recovery mechanism list without merging: setting only
    verified_email at priority 1 leaves exactly that entry, and setting the original list restores it."""
    cog = ctx.client("cognito-idp")
    pool_id = _create_user_pool(ctx, AccountRecoverySetting={
        "RecoveryMechanisms": [dict(m) for m in _UPSTREAM_RECOVERY]})

    before = cog.describe_user_pool(
        UserPoolId=pool_id)["UserPool"]["AccountRecoverySetting"]["RecoveryMechanisms"]
    assert before == _UPSTREAM_RECOVERY, (
        f"the pool starts in the audited phone-first shape; got {before!r}"
    )

    cog.update_user_pool(
        UserPoolId=pool_id,
        AutoVerifiedAttributes=["email"],
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        AccountRecoverySetting={"RecoveryMechanisms": [
            {"Priority": 1, "Name": "verified_email"}]},
    )

    after = cog.describe_user_pool(
        UserPoolId=pool_id)["UserPool"]["AccountRecoverySetting"]["RecoveryMechanisms"]
    assert len(after) == 1, (
        f"the update declared ONE mechanism, so the list must be replaced rather than merged; got "
        f"{after!r}"
    )
    assert after == [{"Priority": 1, "Name": "verified_email"}], (
        f"the surviving mechanism is the one the update declared, at the priority it declared; got "
        f"{after!r}"
    )
    # Stated separately so a merge failure names itself: this is the remediation the audit
    # recommends, and a merging emulator leaves the phone entry here.
    names = [m["Name"] for m in after]
    assert "verified_phone_number" not in names, (
        f"the phone mechanism must be GONE after an update that omits it -- a merge would leave it "
        f"in place and the misleading config would survive the remediation; got {names!r}"
    )

    # And the replacement is not a one-way narrowing: updating back to two mechanisms restores both,
    # so the single-element result above was the update's doing and not a cap.
    cog.update_user_pool(
        UserPoolId=pool_id,
        AutoVerifiedAttributes=["email"],
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        AccountRecoverySetting={"RecoveryMechanisms": [dict(m) for m in _UPSTREAM_RECOVERY]},
    )
    restored = cog.describe_user_pool(
        UserPoolId=pool_id)["UserPool"]["AccountRecoverySetting"]["RecoveryMechanisms"]
    assert restored == _UPSTREAM_RECOVERY, (
        f"an update back to two mechanisms must restore both in order; got {restored!r}"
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
