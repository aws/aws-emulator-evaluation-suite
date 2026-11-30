"""deleted-resource-server-describe-and-update-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deleted-resource-server-describe-and-update-rejected'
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After DeleteResourceServer, DescribeResourceServer and UpdateResourceServer on that
    identifier fail with ResourceNotFoundException, a sibling server still describes, and the
    identifier can be created again.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-rsgone-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    doomed = ctx.unique_name("sim2real-ledger-")
    sibling = ctx.unique_name("sim2real-catalog-")
    for identifier in (doomed, sibling):
        idp.create_resource_server(
            UserPoolId=pool_id, Identifier=identifier, Name="Ledger service",
            Scopes=[{"ScopeName": "entries.read", "ScopeDescription": "Read ledger entries"}],
        )
        ctx.on_cleanup(_teardown(
            lambda ident=identifier: idp.delete_resource_server(
                UserPoolId=pool_id, Identifier=ident),
            "ResourceNotFoundException"))

    before = idp.describe_resource_server(UserPoolId=pool_id, Identifier=doomed)
    assert before["ResourceServer"].get("Identifier") == doomed, (
        f"the server described before the delete as {before['ResourceServer'].get('Identifier')!r}"
    )

    idp.delete_resource_server(UserPoolId=pool_id, Identifier=doomed)
    missing = ("ResourceNotFoundException", f"{doomed} does not exist in user pool {pool_id}.")

    described = _refusal(lambda: idp.describe_resource_server(UserPoolId=pool_id, Identifier=doomed))
    assert described == missing, f"DescribeResourceServer after the delete gave {described!r}"

    updated = _refusal(lambda: idp.update_resource_server(
        UserPoolId=pool_id, Identifier=doomed, Name="Ledger service v2"))
    assert updated == missing, f"UpdateResourceServer after the delete gave {updated!r}"

    listed = []
    for _ in range(10):
        listed = idp.list_resource_servers(UserPoolId=pool_id, MaxResults=50)["ResourceServers"]
        if [rs.get("Identifier") for rs in listed] == [sibling]:
            break
        time.sleep(2)  # a listing may trail the delete; poll until it drops the server
    assert sorted(rs.get("Identifier") for rs in listed) == [sibling], (
        f"after the delete the pool lists {len(listed)} servers; expected only the sibling, "
        f"deleted one present: {any(rs.get('Identifier') == doomed for rs in listed)!r}"
    )
    kept = idp.describe_resource_server(UserPoolId=pool_id, Identifier=sibling)["ResourceServer"]
    assert kept.get("Identifier") == sibling, (
        f"the sibling server described as {kept.get('Identifier')!r} after the other was deleted"
    )

    idp.create_resource_server(UserPoolId=pool_id, Identifier=doomed, Name="Ledger service v3")
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_resource_server(UserPoolId=pool_id, Identifier=doomed),
        "ResourceNotFoundException"))
    again = idp.describe_resource_server(UserPoolId=pool_id, Identifier=doomed)["ResourceServer"]
    assert (again.get("Name"), again.get("Scopes") or []) == ("Ledger service v3", []), (
        f"the re-created identifier described as {again.get('Name')!r} with scopes "
        f"{again.get('Scopes')!r}, expected the new name and none of the old scopes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
