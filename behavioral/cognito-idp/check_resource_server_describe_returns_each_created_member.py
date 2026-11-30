"""resource-server-describe-returns-each-created-member."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'resource-server-describe-returns-each-created-member'
GROUP = 'resource-servers'
SERVICES = ['cognito-idp']

_SCOPES = [
    {"ScopeName": "orders.read", "ScopeDescription": "Read orders"},
    {"ScopeName": "orders.write", "ScopeDescription": "Create and change orders"},
    {"ScopeName": "audit:export", "ScopeDescription": "Export the audit trail"},
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _scope_map(scopes) -> dict:
    return {s["ScopeName"]: s["ScopeDescription"] for s in scopes}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeResourceServer returns the Identifier, Name, Scopes and UserPoolId each create set,
    for a URL-form identifier with three scopes and a plain identifier created with no scopes.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-rsdesc-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    servers = [
        (f"https://example.com/{ctx.unique_name('sim2real-orders-')}/v1","Order API", _SCOPES),
        (ctx.unique_name("sim2real-reports-"), "Reports, internal", None),
    ]
    for identifier, name, scopes in servers:
        kwargs = {"Scopes": scopes} if scopes is not None else {}
        idp.create_resource_server(UserPoolId=pool_id, Identifier=identifier, Name=name, **kwargs)
        ctx.on_cleanup(_teardown(
            lambda ident=identifier: idp.delete_resource_server(
                UserPoolId=pool_id, Identifier=ident),
            "ResourceNotFoundException"))

    for identifier, name, scopes in servers:
        got = idp.describe_resource_server(UserPoolId=pool_id, Identifier=identifier)
        rs = got["ResourceServer"]
        assert (rs.get("UserPoolId"), rs.get("Identifier"), rs.get("Name")) == (
            pool_id, identifier, name
        ), (
            f"DescribeResourceServer returned Identifier {rs.get('Identifier')!r} and Name "
            f"{rs.get('Name')!r}, expected {identifier!r} and {name!r}, in the created pool: "
            f"{rs.get('UserPoolId') == pool_id!r}"
        )
        if scopes is None:
            assert not rs.get("Scopes"), (
                f"a server created without Scopes described with Scopes {rs.get('Scopes')!r}"
            )
        else:
            described = rs.get("Scopes") or []
            assert len(described) == len(scopes) and _scope_map(described) == _scope_map(scopes), (
                f"{identifier!r} described Scopes {described!r}, expected {scopes!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
