"""refarch-cog-phone-recovery-with-mfa-required-rejected-without-sms-config."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-cog-phone-recovery-with-mfa-required-rejected-without-sms-config"
GROUP = "account-recovery-config"
SERVICES = ["cognito-idp"]

# aws-cdk-lib's default AccountRecovery.PHONE_WITHOUT_MFA_AND_EMAIL: phone first, the reverse of
# the raw API's default.
_UPSTREAM_RECOVERY = [
    {"Priority": 1, "Name": "verified_phone_number"},
    {"Priority": 2, "Name": "verified_email"},
]

_MFA_NEEDS_SMS = (
    "SMS configuration and Auto verification for phone_number are required when MFA is "
    "required/optional"
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateUserPool with MFA ON or OPTIONAL is rejected with InvalidParameterException unless the
    pool has an SmsConfiguration and phone_number auto-verification, and creates nothing; the same
    phone-first-recovery pool with MFA at its default (OFF) is accepted.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa.html
    """
    cog = ctx.client("cognito-idp")
    # Unique names, so the effect-absent read cannot be confused by concurrent runs' pools.
    refused_names = []

    def _create_with(**extra):
        refused_names.append(ctx.unique_name("sim2real-recovery-pool-"))
        kwargs = {
            "PoolName": refused_names[-1],
            "UserPoolTags": {"sim2real": CHECK},
            "UsernameAttributes": ["email"],
            "AutoVerifiedAttributes": ["email"],
            "AccountRecoverySetting": {"RecoveryMechanisms": [dict(m) for m in _UPSTREAM_RECOVERY]},
        }
        kwargs.update(extra)
        return cog.create_user_pool(**kwargs)

    code, message = _error(lambda: _create_with(MfaConfiguration="ON"))
    assert (code, message) == ("InvalidParameterException", _MFA_NEEDS_SMS), (
        f"MFA ON without an SmsConfiguration must be rejected with InvalidParameterException "
        f"{_MFA_NEEDS_SMS!r}; got {code!r}: {message!r}"
    )
    optional_code, optional_message = _error(lambda: _create_with(MfaConfiguration="OPTIONAL"))
    assert (optional_code, optional_message) == ("InvalidParameterException", _MFA_NEEDS_SMS), (
        f"MFA OPTIONAL is refused on the same grounds ({_MFA_NEEDS_SMS!r}); got "
        f"{optional_code!r}: {optional_message!r}"
    )

    created = [p for p in _find_pools_named(ctx, "sim2real-recovery-pool-")
               if p["Name"] in refused_names]
    assert created == [], (
        f"neither rejected CreateUserPool may have created a pool; found {created!r}"
    )

    # Control: the same pool with MFA at its default is accepted, so the rejection is about MFA.
    pool_id = _create_user_pool(ctx, AccountRecoverySetting={
        "RecoveryMechanisms": [dict(m) for m in _UPSTREAM_RECOVERY]})
    pool = cog.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert pool["MfaConfiguration"] == "OFF", (
        f"the control pool defaults MfaConfiguration to OFF; got {pool['MfaConfiguration']!r}"
    )
    assert pool["AccountRecoverySetting"]["RecoveryMechanisms"] == _UPSTREAM_RECOVERY, (
        f"and it holds the phone-first setting AWS would not accept alongside MFA; got "
        f"{pool['AccountRecoverySetting']!r}"
    )


def _create_user_pool(ctx, **extra):
    """A pool with email sign-in and admin-only creation; `extra` overrides or adds members.

    SmsConfiguration is deliberately never passed: its absence is what the rejection depends on.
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
    """The AWS (code, message) fn() raises; fails the check if the call succeeds."""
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
