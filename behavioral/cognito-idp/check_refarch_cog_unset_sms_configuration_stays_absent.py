"""refarch-cog-unset-sms-configuration-stays-absent."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-cog-unset-sms-configuration-stays-absent"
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
    """A pool created without SmsConfiguration omits the member entirely (not {} or null) while
    defaulted members are present, and the absence survives an UpdateUserPool.
    """
    cog = ctx.client("cognito-idp")
    pool_id = _create_user_pool(ctx, AccountRecoverySetting={
        "RecoveryMechanisms": [dict(m) for m in _UPSTREAM_RECOVERY]})

    pool = cog.describe_user_pool(UserPoolId=pool_id)["UserPool"]

    assert "SmsConfiguration" not in pool, (
        f"a pool created without SmsConfiguration must report NO SmsConfiguration member -- not an "
        f"empty map and not a null; DescribeUserPool carried {pool.get('SmsConfiguration')!r}"
    )
    assert "SmsConfigurationFailure" not in pool, (
        f"with no SMS configuration there is no SMS configuration FAILURE to report either; got "
        f"{pool.get('SmsConfigurationFailure')!r}"
    )
    assert "SmsAuthenticationMessage" not in pool, (
        f"an unset SmsAuthenticationMessage must stay absent; got "
        f"{pool.get('SmsAuthenticationMessage')!r}"
    )

    # Members AWS does default are present, so the absences above are not a thin response.
    assert pool.get("MfaConfiguration") == "OFF", (
        f"MfaConfiguration is defaulted rather than omitted, which is what makes the SmsConfiguration "
        f"omission meaningful; got {pool.get('MfaConfiguration')!r}"
    )
    assert pool.get("EmailConfiguration") == {"EmailSendingAccount": "COGNITO_DEFAULT"}, (
        f"an unset EmailConfiguration is DEFAULTED to Cognito's own sender -- the reason the email "
        f"recovery path works while the phone one cannot; got {pool.get('EmailConfiguration')!r}"
    )
    assert pool.get("AdminCreateUserConfig", {}).get("UnusedAccountValidityDays") == 7, (
        f"AdminCreateUserConfig gains a defaulted UnusedAccountValidityDays of 7 that the caller "
        f"never set; got {pool.get('AdminCreateUserConfig')!r}"
    )

    # The priority-1 mechanism needs a verified phone number, which nothing in this pool can produce.
    mechanisms = pool["AccountRecoverySetting"]["RecoveryMechanisms"]
    top = min(mechanisms, key=lambda m: m["Priority"])
    assert top["Name"] == "verified_phone_number", (
        f"the premise is a phone-first pool; the priority-1 mechanism is {top!r}"
    )
    auto_verified = pool.get("AutoVerifiedAttributes") or []
    assert "phone_number" not in auto_verified, (
        f"phone_number must not be auto-verified, or the priority-1 mechanism would be reachable; "
        f"AutoVerifiedAttributes is {auto_verified!r}"
    )
    reachable = [
        m["Name"] for m in sorted(mechanisms, key=lambda m: m["Priority"])
        if m["Name"] != "verified_phone_number" or (
            "SmsConfiguration" in pool and "phone_number" in auto_verified)
    ]
    assert reachable == ["verified_email"], (
        f"with no SmsConfiguration and phone_number not auto-verified, the only reachable recovery "
        f"mechanism is verified_email; the config implies {reachable!r}"
    )

    cog.update_user_pool(
        UserPoolId=pool_id, AutoVerifiedAttributes=["email"],
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        AccountRecoverySetting={"RecoveryMechanisms": [
            {"Priority": 1, "Name": "verified_email"}]},
    )
    after = cog.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert "SmsConfiguration" not in after, (
        f"UpdateUserPool must not materialise an SmsConfiguration that was never set; the pool now "
        f"carries {after.get('SmsConfiguration')!r}"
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
