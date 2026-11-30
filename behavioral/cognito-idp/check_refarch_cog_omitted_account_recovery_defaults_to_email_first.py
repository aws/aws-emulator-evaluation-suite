"""refarch-cog-omitted-account-recovery-defaults-to-email-first."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-cog-omitted-account-recovery-defaults-to-email-first"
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
    """A pool created without AccountRecoverySetting returns verified_email at priority 1 and
    verified_phone_number at 2, while a pool created with the phone-first list returns exactly that list."""
    cog = ctx.client("cognito-idp")
    pool_id = _create_user_pool(ctx)  # no AccountRecoverySetting passed at all

    pool = cog.describe_user_pool(UserPoolId=pool_id)["UserPool"]

    assert "AccountRecoverySetting" in pool, (
        f"an omitted AccountRecoverySetting is MATERIALISED with the service default, not left "
        f"absent; DescribeUserPool returned keys {sorted(pool)!r}"
    )
    mechanisms = pool["AccountRecoverySetting"]["RecoveryMechanisms"]
    assert len(mechanisms) == 2, (
        f"the default carries two mechanisms; got {mechanisms!r}"
    )
    assert mechanisms == [
        {"Priority": 1, "Name": "verified_email"},
        {"Priority": 2, "Name": "verified_phone_number"},
    ], (
        f"the API's own default is EMAIL first and phone second -- the reverse of aws-cdk-lib's "
        f"PHONE_WITHOUT_MFA_AND_EMAIL default, which is what put phone at priority 1 in the "
        f"stack. Got {mechanisms!r}"
    )
    # Stated as its own assertion because it is the fact that makes the audit's finding a STACK
    # defect: the service would not have produced the audited ordering unaided.
    assert mechanisms[0]["Name"] != _UPSTREAM_RECOVERY[0]["Name"], (
        f"the default's priority-1 mechanism must differ from the audited stack's, or this check "
        f"establishes nothing; both are {mechanisms[0]['Name']!r}"
    )
    # An explicitly passed setting overrides the default, which is what proves the default above was
    # a default rather than the only value this pool shape can hold.
    explicit = _create_user_pool(ctx, AccountRecoverySetting={
        "RecoveryMechanisms": [dict(m) for m in _UPSTREAM_RECOVERY]})
    explicit_mechanisms = cog.describe_user_pool(
        UserPoolId=explicit)["UserPool"]["AccountRecoverySetting"]["RecoveryMechanisms"]
    assert explicit_mechanisms == _UPSTREAM_RECOVERY, (
        f"an explicit setting must override the default; got {explicit_mechanisms!r}"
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
