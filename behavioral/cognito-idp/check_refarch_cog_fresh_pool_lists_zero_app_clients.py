"""refarch-cog-fresh-pool-lists-zero-app-clients."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-cog-fresh-pool-lists-zero-app-clients"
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
    """A pool with no app clients returns UserPoolClients as a present, empty list (not omitted),
    and the list holds exactly the one client once it is created.
    """
    cog = ctx.client("cognito-idp")
    pool_id = _create_user_pool(ctx, AccountRecoverySetting={
        "RecoveryMechanisms": [dict(m) for m in _UPSTREAM_RECOVERY]})

    resp = cog.list_user_pool_clients(UserPoolId=pool_id, MaxResults=60)
    assert "UserPoolClients" in resp, (
        f"UserPoolClients must be PRESENT and empty on a pool with no clients, not omitted; the "
        f"response carried keys {sorted(resp)!r}"
    )
    assert resp["UserPoolClients"] == [], (
        f"a fresh pool has no app clients; got {resp['UserPoolClients']!r}"
    )
    assert "NextToken" not in resp, (
        f"an empty single page must carry no NextToken; got {resp.get('NextToken')!r}"
    )
    assert _list_all_clients(ctx, pool_id) == [], (
        f"the paginated read must agree; got {_list_all_clients(ctx, pool_id)!r}"
    )

    # With no client (ForgotPassword needs a ClientId) and admin-only sign-up, there is no
    # self-service recovery.
    admin_config = cog.describe_user_pool(UserPoolId=pool_id)["UserPool"]["AdminCreateUserConfig"]
    assert admin_config["AllowAdminCreateUserOnly"] is True, (
        f"the pool sets selfSignUpEnabled: false, so AllowAdminCreateUserOnly must be True; "
        f"got {admin_config!r}"
    )

    # The emptiness is a real count, not an unimplemented list.
    client = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-recovery-client-"),
    )["UserPoolClient"]
    client_id = client["ClientId"]
    ctx.on_cleanup(lambda: cog.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id))

    after = _list_all_clients(ctx, pool_id)
    assert len(after) == 1, (
        f"one created client must make the list a one-element list; got {after!r}"
    )
    assert after[0]["ClientId"] == client_id, (
        f"the listed client should be the one created; got {after[0]!r}"
    )
    assert after[0]["UserPoolId"] == pool_id, (
        f"the listed client should name its own pool; got {after[0]!r}"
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


def _list_all_clients(ctx, pool_id) -> list:
    """Every app client in the pool, following NextToken."""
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
