"""create-resource-server-scope-description-over-256-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resource-server-scope-description-over-256-rejected"
GROUP = "validation"
SERVICES = ["cognito-idp"]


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
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _description(length: int) -> str:
    """A readable scope description of exactly ``length`` characters."""
    text = ("Grants read access to the inventory of one tenant. " * 8)[:length]
    assert len(text) == length, f"built a description of {len(text)} characters, wanted {length}"
    return text


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A scope description of 256 characters is stored verbatim and one of 257 is refused at create,
    leaving no resource server behind under the refused identifier.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-scopedesc-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    at_limit = _description(256)
    accepted_id = "inventory-at-limit"
    idp.create_resource_server(
        UserPoolId=pool_id,
        Identifier=accepted_id,
        Name="inventory at limit",
        Scopes=[{"ScopeName": "inventory.read", "ScopeDescription": at_limit}],
    )
    stored = idp.describe_resource_server(UserPoolId=pool_id, Identifier=accepted_id)
    scopes = stored["ResourceServer"]["Scopes"]
    assert [s["ScopeName"] for s in scopes] == ["inventory.read"], (
        f"the at-limit resource server lists scopes {[s['ScopeName'] for s in scopes]!r}"
    )
    assert scopes[0]["ScopeDescription"] == at_limit, (
        f"a 256-character description came back as {len(scopes[0]['ScopeDescription'])} characters"
    )

    over_limit = _description(257)
    refused_id = "inventory-over-limit"
    code, message = _refusal(
        lambda: idp.create_resource_server(
            UserPoolId=pool_id,
            Identifier=refused_id,
            Name="inventory over limit",
            Scopes=[{"ScopeName": "inventory.read", "ScopeDescription": over_limit}],
        )
    )
    expected = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{over_limit}' at 'scopes.1.member.scopeDescription' "
        "failed to satisfy constraint: Member must have length less than or equal to 256",
    )
    assert (code, message) == expected, f"a 257-character description gave {(code, message)!r}"

    code, message = _refusal(
        lambda: idp.describe_resource_server(UserPoolId=pool_id, Identifier=refused_id)
    )
    absent = ("ResourceNotFoundException", f"{refused_id} does not exist in user pool {pool_id}.")
    assert (code, message) == absent, f"reading the refused identifier gave {(code, message)!r}"

    pages = idp.get_paginator("list_resource_servers").paginate(UserPoolId=pool_id, MaxResults=50)
    listed = sorted(rs["Identifier"] for page in pages for rs in page["ResourceServers"])
    assert listed == [accepted_id], f"the pool lists resource servers {listed!r}, expected only {accepted_id!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
