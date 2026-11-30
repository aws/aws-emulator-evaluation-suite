"""create-user-pool-client-allowed-oauth-scopes-count-bound-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-pool-client-allowed-oauth-scopes-count-bound-rejected"
GROUP = "app-clients"
SERVICES = ["cognito-idp"]

_MAX_SCOPES = 50


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _client_names(idp, pool_id: str) -> list[str]:
    names = []
    for page in idp.get_paginator("list_user_pool_clients").paginate(
        UserPoolId=pool_id, MaxResults=20
    ):
        names.extend(c["ClientName"] for c in page["UserPoolClients"])
    return sorted(names)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An app client may allow 50 custom scopes, all stored; a create allowing 51 is refused
    and leaves no app client in the pool.
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-scopecount-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    server = ctx.unique_name("sim2real-inventory-")
    idp.create_resource_server(
        UserPoolId=pool_id,
        Identifier=server,
        Name="inventory",
        Scopes=[
            {"ScopeName": f"perm{n:02d}", "ScopeDescription": f"permission {n}"}
            for n in range(1, _MAX_SCOPES + 2)
        ],
    )
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_resource_server(UserPoolId=pool_id, Identifier=server),
            "ResourceNotFoundException",
        )
    )
    every_scope = [f"{server}/perm{n:02d}" for n in range(1, _MAX_SCOPES + 2)]

    kept_name = ctx.unique_name("sim2real-fifty-")
    kept = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=kept_name,
        GenerateSecret=True,
        ExplicitAuthFlows=["ALLOW_CLIENT_TOKEN_AUTH"],
        AllowedOAuthScopes=every_scope[:_MAX_SCOPES],
    )["UserPoolClient"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=kept["ClientId"]),
            "ResourceNotFoundException",
        )
    )
    read = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=kept["ClientId"])
    stored = sorted(read["UserPoolClient"]["AllowedOAuthScopes"])
    assert stored == sorted(every_scope[:_MAX_SCOPES]), (
        f"the client stored {len(stored)} scopes, missing "
        f"{sorted(set(every_scope[:_MAX_SCOPES]) - set(stored))!r}"
    )

    bare_name = ctx.unique_name("sim2real-noscopes-")
    bare = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=bare_name, AllowedOAuthScopes=[]
    )["UserPoolClient"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=bare["ClientId"]),
            "ResourceNotFoundException",
        )
    )
    read = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=bare["ClientId"])
    assert "AllowedOAuthScopes" not in read["UserPoolClient"], (
        f"a client created with an empty scope list reads back "
        f"{read['UserPoolClient'].get('AllowedOAuthScopes')!r}"
    )

    refused_name = ctx.unique_name("sim2real-fiftyone-")
    got = _refusal(
        lambda: idp.create_user_pool_client(
            UserPoolId=pool_id,
            ClientName=refused_name,
            GenerateSecret=True,
            ExplicitAuthFlows=["ALLOW_CLIENT_TOKEN_AUTH"],
            AllowedOAuthScopes=every_scope,
        )
    )
    want = (
        "LimitExceededException",
        f"The limit for user pool total allowed oauth scopes is: {_MAX_SCOPES}.",
    )
    assert got == want, f"allowing {len(every_scope)} scopes gave {got!r}"

    names = _client_names(idp, pool_id)
    assert names == sorted([kept_name, bare_name]), (
        f"the pool lists app clients {names!r}, expected only {kept_name!r} and {bare_name!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
