"""refarch-cog-self-signup-rejected-when-admin-create-only."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-cog-self-signup-rejected-when-admin-create-only"
GROUP = "account-recovery-flow"
SERVICES = ["cognito-idp"]

# The pool sets no accountRecovery, so the phone-first ordering the task audits is
# aws-cdk-lib's OWN default (AccountRecovery.PHONE_WITHOUT_MFA_AND_EMAIL) -- and it is the REVERSE
# of the raw API's default.
_UPSTREAM_RECOVERY = [
    {"Priority": 1, "Name": "verified_phone_number"},
    {"Priority": 2, "Name": "verified_email"},
]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A pool with AllowAdminCreateUserOnly refuses SignUp with NotAuthorizedException and creates no
    user, while AdminCreateUser on the same pool still succeeds -- the refusal is specific to the
    self-service API, not a sign that the pool itself is unusable.
    """
    cog = ctx.client("cognito-idp")
    pool_id = _create_user_pool(ctx, AccountRecoverySetting={
        "RecoveryMechanisms": [dict(m) for m in _UPSTREAM_RECOVERY]})
    client_id = _create_client(ctx, pool_id)

    pool = cog.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert pool["AdminCreateUserConfig"]["AllowAdminCreateUserOnly"] is True, (
        f"the premise is an admin-create-only pool; got {pool['AdminCreateUserConfig']!r}"
    )

    email = "sim2real-recovery-selfsignup@example.com"
    code, message = _error_response(lambda: cog.sign_up(
        ClientId=client_id, Password="Sim2Real!Recovery9x", Username=email,
        UserAttributes=[{"Name": "phone_number", "Value": "+15005550006"}],
    ))
    assert (code, message) == ("NotAuthorizedException", "SignUp is not permitted for this user pool"), (
        f"SignUp on an admin-create-only pool must be refused with NotAuthorizedException and the "
        f"exact message AWS returns; got {(code, message)!r}"
    )

    # Effect absent: the refused sign-up created no user, so no self-registered phone number exists.
    users = _list_all_users(ctx, pool_id)
    assert users == [], (
        f"the refused SignUp must not have created a user; ListUsers returned "
        f"{[u['Username'] for u in users]!r}"
    )

    # POSITIVE CONTROL: the admin path works on the same pool with the same client present, so the
    # refusal is attributable to AllowAdminCreateUserOnly and not to the pool being unusable.
    cog.admin_create_user(
        UserPoolId=pool_id, Username=email, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": email},
                        {"Name": "email_verified", "Value": "true"}],
    )
    users = _list_all_users(ctx, pool_id)
    assert len(users) == 1, (
        f"AdminCreateUser must succeed on the same pool, leaving exactly one user; ListUsers "
        f"returned {[u['Username'] for u in users]!r}"
    )
    # The user's Username is NOT the email. A pool with UsernameAttributes=["email"] treats the
    # address as an ALIAS and assigns an opaque `sub` UUID as the Username, so the address has to be
    # read out of the attributes. AdminGetUser accepts either handle, which is what hides this.
    attributes = {a["Name"]: a["Value"] for a in users[0]["Attributes"]}
    assert attributes.get("email") == email, (
        f"the created user should carry the requested email attribute; got {attributes!r}"
    )
    assert users[0]["Username"] == attributes["sub"], (
        f"in an email-alias pool the Username is the opaque sub, not the address; the user is "
        f"{users[0]['Username']!r} with sub {attributes.get('sub')!r}"
    )
    assert users[0]["Username"] != email, (
        f"the Username must not be the email address itself; got {users[0]['Username']!r}"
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


def _error_response(fn) -> tuple:
    """The AWS error (code, message) fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error response")


def _create_client(ctx, pool_id):
    cog = ctx.client("cognito-idp")
    resp = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-recovery-client-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]
    client_id = resp["ClientId"]
    ctx.on_cleanup(lambda: cog.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id))
    return client_id


def _list_all_users(ctx, pool_id) -> list:
    """Every user in the pool, paginated."""
    cog = ctx.client("cognito-idp")
    assert cog.can_paginate("list_users"), "list_users has no paginator"
    users = []
    for page in cog.get_paginator("list_users").paginate(UserPoolId=pool_id):
        users.extend(page.get("Users") or [])
    return users


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
