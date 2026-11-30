"""resource-server-list-pages-agree-with-describe."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'resource-server-list-pages-agree-with-describe'
GROUP = 'resource-servers'
SERVICES = ['cognito-idp']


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


def _view(rs) -> tuple:
    """The members both reads carry, with scopes as an order-free set."""
    scopes = frozenset((s["ScopeName"], s["ScopeDescription"]) for s in rs.get("Scopes") or [])
    return rs.get("UserPoolId"), rs.get("Identifier"), rs.get("Name"), scopes


def _pages(idp, pool_id) -> list:
    """Every server the pool lists, read one item per page."""
    listed, token = [], None
    for _ in range(10):
        kwargs = {"NextToken": token} if token else {}
        page = idp.list_resource_servers(UserPoolId=pool_id, MaxResults=1, **kwargs)
        assert len(page["ResourceServers"]) <= 1, (
            f"MaxResults=1 returned a page of {len(page['ResourceServers'])} servers"
        )
        listed.extend(page["ResourceServers"])
        token = page.get("NextToken")
        if not token:
            return listed
    raise AssertionError("ListResourceServers still returned a NextToken after 10 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paged one server at a time, ListResourceServers yields every server of the pool once, and
    each item matches DescribeResourceServer on Identifier, Name, Scopes and UserPoolId.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-rslist-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    created = {}
    for i, n_scopes in enumerate((0, 1, 2)):
        identifier = ctx.unique_name(f"sim2real-svc{i}-")
        scopes = [{"ScopeName": f"act{j}", "ScopeDescription": f"Action {j} of service {i}"}
                  for j in range(n_scopes)]
        idp.create_resource_server(UserPoolId=pool_id, Identifier=identifier,
                                   Name=f"Service {i}", Scopes=scopes)
        ctx.on_cleanup(_teardown(
            lambda ident=identifier: idp.delete_resource_server(
                UserPoolId=pool_id, Identifier=ident),
            "ResourceNotFoundException"))
        created[identifier] = scopes

    listed = []
    for _ in range(10):
        listed = _pages(idp, pool_id)
        if sorted(rs.get("Identifier") for rs in listed) == sorted(created):
            break
        time.sleep(2)  # a listing may trail the creates; poll until it holds them

    identifiers = [rs.get("Identifier") for rs in listed]
    assert sorted(identifiers) == sorted(created), (
        f"the pages listed {len(identifiers)} servers with {len(set(identifiers))} distinct ids; "
        f"expected exactly the {len(created)} created, each once"
    )
    for item in listed:
        described = idp.describe_resource_server(
            UserPoolId=pool_id, Identifier=item["Identifier"])["ResourceServer"]
        assert _view(item) == _view(described), (
            f"the list item and DescribeResourceServer disagree for {item['Identifier']!r}: "
            f"name {item.get('Name')!r} vs {described.get('Name')!r}, scopes "
            f"{sorted(_view(item)[3])!r} vs {sorted(_view(described)[3])!r}"
        )
        expected_scopes = {(s["ScopeName"], s["ScopeDescription"])
                           for s in created[item["Identifier"]]}
        assert _view(described)[3] == expected_scopes, (
            f"{item['Identifier']!r} carries scopes {sorted(_view(described)[3])!r}, "
            f"expected {sorted(expected_scopes)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
