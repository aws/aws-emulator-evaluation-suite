"""refarch-cog-verified-phone-still-recovers-by-email-without-sms-config."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-cog-verified-phone-still-recovers-by-email-without-sms-config"
GROUP = "account-recovery-flow"
SERVICES = ["cognito-idp"]

# aws-cdk-lib's default AccountRecovery.PHONE_WITHOUT_MFA_AND_EMAIL: phone first, the reverse of
# the raw API's default.
_UPSTREAM_RECOVERY = [
    {"Priority": 1, "Name": "verified_phone_number"},
    {"Priority": 2, "Name": "verified_email"},
]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ForgotPassword on a phone-first pool returns DeliveryMedium EMAIL and a MASKED destination even
    for a user whose phone_number IS verified, because with no SmsConfiguration the priority-1
    mechanism is skipped -- a phone-less user gets the identical answer either way."""
    cog = ctx.client("cognito-idp")
    pool_id = _create_user_pool(ctx, AccountRecoverySetting={
        "RecoveryMechanisms": [dict(m) for m in _UPSTREAM_RECOVERY]})
    client_id = _create_client(ctx, pool_id)

    # Establish the premise from the service, not from the factory.
    pool = cog.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert pool["AccountRecoverySetting"]["RecoveryMechanisms"][0]["Name"] == \
        "verified_phone_number", (
        f"the premise is a phone-FIRST pool; priority 1 is "
        f"{pool['AccountRecoverySetting']['RecoveryMechanisms'][0]!r}"
    )
    assert "SmsConfiguration" not in pool, (
        f"the premise is a pool that cannot send SMS; it carries "
        f"{pool.get('SmsConfiguration')!r}"
    )

    email = "sim2real-recovery-phone@example.com"
    _create_confirmed_user(ctx, pool_id, email, [
        {"Name": "email", "Value": email},
        {"Name": "email_verified", "Value": "true"},
        {"Name": "phone_number", "Value": "+15005550006"},
        {"Name": "phone_number_verified", "Value": "true"},
    ])
    # The user really does have a verified phone number, which is what makes the fallback below
    # attributable to the pool's delivery capability rather than to the user's attributes.
    attrs = {a["Name"]: a["Value"] for a in
             cog.admin_get_user(UserPoolId=pool_id, Username=email)["UserAttributes"]}
    assert attrs.get("phone_number_verified") == "true", (
        f"the user must carry a VERIFIED phone number; the attributes are {attrs!r}"
    )
    assert attrs.get("email_verified") == "true", (
        f"the user must also carry a verified email for the fallback to be available; got {attrs!r}"
    )

    details = cog.forgot_password(ClientId=client_id, Username=email)["CodeDeliveryDetails"]

    assert details["DeliveryMedium"] == "EMAIL", (
        f"the priority-1 verified_phone_number mechanism is SKIPPED because the pool has no "
        f"SmsConfiguration, so recovery falls through to priority-2 verified_email even for a user "
        f"whose phone IS verified; Cognito reported DeliveryMedium "
        f"{details['DeliveryMedium']!r}"
    )
    assert details["AttributeName"] == "email", (
        f"the attribute used for recovery should be email, not phone_number; got "
        f"{details['AttributeName']!r}"
    )
    # The destination is masked: an emulator echoing the full address leaks an unauthenticated
    # user-enumeration oracle, and a caller that displays it verbatim would publish it.
    assert details["Destination"] != email, (
        f"the destination must be MASKED, not the address itself; got {details['Destination']!r}"
    )
    assert "*" in details["Destination"], (
        f"the masked destination should contain masking characters; got "
        f"{details['Destination']!r}"
    )
    assert details["Destination"].startswith(email[0]), (
        f"the mask should keep the leading character of the local part so a user can recognise the "
        f"address; got {details['Destination']!r} for {email!r}"
    )

    # A user with NO phone attribute at all gets the identical answer -- so the verified phone made no
    # difference whatsoever, which is the finding stated as a comparison rather than as prose.
    plain = "sim2real-recovery-nophone@example.com"
    _create_confirmed_user(ctx, pool_id, plain, [
        {"Name": "email", "Value": plain},
        {"Name": "email_verified", "Value": "true"},
    ])
    plain_details = cog.forgot_password(ClientId=client_id, Username=plain)["CodeDeliveryDetails"]
    assert plain_details["DeliveryMedium"] == details["DeliveryMedium"], (
        f"a user with a verified phone and a user with no phone at all must receive the same "
        f"recovery medium; got {details['DeliveryMedium']!r} and "
        f"{plain_details['DeliveryMedium']!r}"
    )
    assert plain_details["AttributeName"] == "email", (
        f"the phone-less user also recovers by email; got {plain_details['AttributeName']!r}"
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


def _create_client(ctx, pool_id):
    cog = ctx.client("cognito-idp")
    resp = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-recovery-client-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]
    client_id = resp["ClientId"]
    ctx.on_cleanup(lambda: cog.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id))
    return client_id


def _create_confirmed_user(ctx, pool_id, username, attributes):
    """An admin-created user moved to CONFIRMED, which is what ForgotPassword requires.

    MessageAction=SUPPRESS keeps the invitation out of Cognito's default email quota; the password is
    set Permanent so the user leaves FORCE_CHANGE_PASSWORD, in which recovery is refused.
    """
    cog = ctx.client("cognito-idp")
    cog.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        UserAttributes=attributes,
    )
    # The user is deleted with the pool, so no separate cleanup slot is registered for it: a
    # per-user delete_user would run AFTER the pool delete under LIFO and fail.
    cog.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password="Sim2Real!Recovery9x", Permanent=True,
    )
    status = cog.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "CONFIRMED", (
        f"a permanent password should move the user to CONFIRMED; {username!r} is {status!r}"
    )
    return username


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
