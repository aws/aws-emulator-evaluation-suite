"""refarch-cog-forgot-password-unknown-client-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-cog-forgot-password-unknown-client-rejected"
GROUP = "account-recovery-flow"
SERVICES = ["cognito-idp"]

# A pool with email-only sign-in and admin-only user creation, and no explicit AccountRecovery
# setting -- so this is aws-cdk-lib's OWN default (AccountRecovery.PHONE_WITHOUT_MFA_AND_EMAIL), the
# REVERSE of the raw API's default.
_UPSTREAM_RECOVERY = [
    {"Priority": 1, "Name": "verified_phone_number"},
    {"Priority": 2, "Name": "verified_email"},
]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With no app client there is no way to start recovery: ForgotPassword against a well-formed
    but nonexistent ClientId is ResourceNotFoundException, with a message that conflates the
    username and client so neither can be enumerated."""
    cog = ctx.client("cognito-idp")
    pool_id = _create_user_pool(ctx, AccountRecoverySetting={
        "RecoveryMechanisms": [dict(m) for m in _UPSTREAM_RECOVERY]})

    # The premise, read from the service: the audited pool shape has no client.
    assert _list_all_clients(ctx, pool_id) == [], (
        f"the premise is a pool with zero app clients; got {_list_all_clients(ctx, pool_id)!r}"
    )

    email = "sim2real-recovery-noclient@example.com"
    # A syntactically valid client id -- 26 lowercase alphanumerics -- that names no client, so the
    # rejection is about resolution rather than about format.
    absent_client = "abcdefghij0123456789klmnop"
    code = _error_code(lambda: cog.forgot_password(ClientId=absent_client, Username=email))
    assert code == "ResourceNotFoundException", (
        f"a well-formed ClientId that names no client must be rejected with "
        f"ResourceNotFoundException; got {code!r}"
    )
    message = _error_message(lambda: cog.forgot_password(ClientId=absent_client, Username=email))
    # The message names the PAIR, not either half: that is what keeps it from being an enumeration
    # oracle, and it is a behaviour an emulator has to choose deliberately.
    assert message == "Username/client id combination not found.", (
        f"the message must refuse the username/client-id COMBINATION rather than naming which half "
        f"was wrong; got {message!r}"
    )
    assert email not in message, (
        f"the message must not echo the username back to an unauthenticated caller; got {message!r}"
    )

    # POSITIVE CONTROL: create the client the audited pool lacks, and the same username -- now a real
    # user -- recovers. So the refusal is attributable to the missing client, not to the pool.
    client_id = _create_client(ctx, pool_id)
    _create_confirmed_user(ctx, pool_id, email, [
        {"Name": "email", "Value": email},
        {"Name": "email_verified", "Value": "true"},
    ])
    details = cog.forgot_password(ClientId=client_id, Username=email)["CodeDeliveryDetails"]
    assert details["DeliveryMedium"] == "EMAIL", (
        f"with a real client the same recovery request succeeds by email; got {details!r}"
    )

    # And here is the asymmetry, which is the sharpest thing in this cell: an unknown USERNAME under a
    # real client carries the SAME message and a DIFFERENT error code. So Cognito withholds the
    # distinction in the human-readable half and hands it back in the machine-readable one -- the
    # message alone is not an enumeration oracle, the code pair is. An emulator that returns one code
    # for both cases is more private than real AWS and breaks a client that branches on the code; one
    # that returns matching codes and differentiated messages is the reverse.
    unknown_user_code = _error_code(lambda: cog.forgot_password(
        ClientId=client_id, Username="sim2real-recovery-absent@example.com"))
    assert unknown_user_code == "UserNotFoundException", (
        f"an unknown username under a REAL client is UserNotFoundException, distinct from the "
        f"ResourceNotFoundException an unknown client returns; got {unknown_user_code!r}"
    )
    assert unknown_user_code != code, (
        f"the two failures must carry different error codes, or this cell cannot separate a missing "
        f"client from a missing user; both are {code!r}"
    )
    unknown_user_message = _error_message(lambda: cog.forgot_password(
        ClientId=client_id, Username="sim2real-recovery-absent@example.com"))
    assert unknown_user_message == message, (
        f"the two failures must share their MESSAGE, which is what keeps the message from naming "
        f"which half was wrong; got {unknown_user_message!r} against {message!r}"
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


def _list_all_clients(ctx, pool_id) -> list:
    """Every app client, paginated. The pool is fresh here, but a page-one read is never the answer."""
    cog = ctx.client("cognito-idp")
    clients = []
    token = None
    while True:
        kwargs = {"UserPoolId": pool_id, "MaxResults": 60}
        if token:
            kwargs["NextToken"] = token
        resp = cog.list_user_pool_clients(**kwargs)
        clients.extend(resp.get("UserPoolClients") or [])
        token = resp.get("NextToken")
        if not token:
            return clients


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
