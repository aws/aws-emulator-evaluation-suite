"""refarch-cog-single-mechanism-at-priority-two-round-trips."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-cog-single-mechanism-at-priority-two-round-trips"
GROUP = "account-recovery-config"
SERVICES = ["cognito-idp"]

# aws-cdk-lib's default AccountRecovery.PHONE_WITHOUT_MFA_AND_EMAIL; the raw API default is the
# reverse order.
_UPSTREAM_RECOVERY = [
    {"Priority": 1, "Name": "verified_phone_number"},
    {"Priority": 2, "Name": "verified_email"},
]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A recovery setting with one mechanism at priority 2 and no priority 1 is accepted and
    round-trips unrenumbered; priorities are caller-owned labels, not a dense sequence.
    """
    cog = ctx.client("cognito-idp")
    pool_id = _create_user_pool(ctx, AccountRecoverySetting={
        "RecoveryMechanisms": [{"Priority": 2, "Name": "verified_email"}]})

    mechanisms = cog.describe_user_pool(
        UserPoolId=pool_id)["UserPool"]["AccountRecoverySetting"]["RecoveryMechanisms"]
    assert len(mechanisms) == 1, (
        f"one mechanism was declared, so exactly one must come back; got {mechanisms!r}"
    )
    assert mechanisms == [{"Priority": 2, "Name": "verified_email"}], (
        f"a lone mechanism keeps the priority it was given -- it is NOT renumbered to 1; got "
        f"{mechanisms!r}"
    )
    assert mechanisms[0]["Priority"] == 2, (
        f"the priority must survive as 2; got {mechanisms[0]['Priority']!r}"
    )

    # admin_only cannot be combined with other mechanisms but is valid on its own.
    admin_only = _create_user_pool(ctx, AccountRecoverySetting={
        "RecoveryMechanisms": [{"Priority": 1, "Name": "admin_only"}]})
    admin_mechanisms = cog.describe_user_pool(
        UserPoolId=admin_only)["UserPool"]["AccountRecoverySetting"]["RecoveryMechanisms"]
    assert admin_mechanisms == [{"Priority": 1, "Name": "admin_only"}], (
        f"admin_only is valid as the only mechanism; got {admin_mechanisms!r}"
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
