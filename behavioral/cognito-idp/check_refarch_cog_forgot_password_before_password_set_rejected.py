"""refarch-cog-forgot-password-before-password-set-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-cog-forgot-password-before-password-set-rejected"
GROUP = "account-recovery-flow"
SERVICES = ["cognito-idp"]

# This pool mirrors a CDK stack with signInAliases {email: true} (-> UsernameAttributes/
# AutoVerifiedAttributes ["email"]) and selfSignUpEnabled: false (-> AllowAdminCreateUserOnly), with
# no accountRecovery set -- so recovery falls to aws-cdk-lib's OWN default
# (AccountRecovery.PHONE_WITHOUT_MFA_AND_EMAIL), the REVERSE of the raw API's default.
_UPSTREAM_RECOVERY = [
    {"Priority": 1, "Name": "verified_phone_number"},
    {"Priority": 2, "Name": "verified_email"},
]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An admin-created user still in FORCE_CHANGE_PASSWORD cannot start recovery: ForgotPassword is
    rejected with NotAuthorizedException naming the user's state, not InvalidParameterException. The
    identical call succeeds once a permanent password moves the same user to CONFIRMED."""
    cog = ctx.client("cognito-idp")
    pool_id = _create_user_pool(ctx, AccountRecoverySetting={
        "RecoveryMechanisms": [dict(m) for m in _UPSTREAM_RECOVERY]})
    client_id = _create_client(ctx, pool_id)

    email = "sim2real-recovery-forced@example.com"
    cog.admin_create_user(
        UserPoolId=pool_id, Username=email, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": email},
                        {"Name": "email_verified", "Value": "true"}],
    )
    status = cog.admin_get_user(UserPoolId=pool_id, Username=email)["UserStatus"]
    assert status == "FORCE_CHANGE_PASSWORD", (
        f"an admin-created user with no password starts in FORCE_CHANGE_PASSWORD -- the state every "
        f"user of an AllowAdminCreateUserOnly pool passes through; got {status!r}"
    )

    code = _error_code(lambda: cog.forgot_password(ClientId=client_id, Username=email))
    assert code == "NotAuthorizedException", (
        f"recovery for a user in FORCE_CHANGE_PASSWORD is refused as NotAuthorizedException, not as "
        f"an InvalidParameterException; got {code!r}"
    )
    message = _error_message(lambda: cog.forgot_password(ClientId=client_id, Username=email))
    assert message == "User password cannot be reset in the current state.", (
        f"the message should attribute the refusal to the user's STATE, which is what makes it "
        f"actionable; got {message!r}"
    )

    # Effect absent: the refused call did not advance the user's state.
    still = cog.admin_get_user(UserPoolId=pool_id, Username=email)["UserStatus"]
    assert still == "FORCE_CHANGE_PASSWORD", (
        f"the refused ForgotPassword must not change the user's status; it is now {still!r}"
    )

    # POSITIVE CONTROL: one permanent password later, the identical call succeeds -- so the refusal is
    # attributable to the state and not to the pool, the client or the user's attributes.
    cog.admin_set_user_password(
        UserPoolId=pool_id, Username=email, Password="Sim2Real!Recovery9x", Permanent=True,
    )
    confirmed = cog.admin_get_user(UserPoolId=pool_id, Username=email)["UserStatus"]
    assert confirmed == "CONFIRMED", (
        f"a permanent password should move the user to CONFIRMED; got {confirmed!r}"
    )
    details = cog.forgot_password(ClientId=client_id, Username=email)["CodeDeliveryDetails"]
    assert details["DeliveryMedium"] == "EMAIL", (
        f"the same call now succeeds and delivers by email; got {details!r}"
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


def _create_client(ctx, pool_id):
    cog = ctx.client("cognito-idp")
    resp = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-recovery-client-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]
    client_id = resp["ClientId"]
    ctx.on_cleanup(lambda: cog.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id))
    return client_id


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
