"""registered-connection-type-list-and-describe-agree."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "registered-connection-type-list-and-describe-agree"
GROUP = "connection-type"
SERVICES = ["glue"]

_DESCRIPTION = "Inventory service reached over REST with an API key"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(glue, name: str) -> list:
    """Every ListConnectionTypes item named ``name``, read in pages of five."""
    found = []
    for page in glue.get_paginator("list_connection_types").paginate(PaginationConfig={"PageSize": 5}):
        found.extend(item for item in page["ConnectionTypes"] if item["ConnectionType"] == name)
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A registered connection type appears once in ListConnectionTypes with the same ConnectionType,
    Description and Capabilities that DescribeConnectionType returns, and both carry what was registered.
    """
    glue = ctx.client("glue")
    name = "REST-" + ctx.unique_name("sim2real-inv-").upper().replace("_", "-")

    glue.register_connection_type(
        ConnectionType=name,
        IntegrationType="REST",
        Description=_DESCRIPTION,
        ConnectionProperties={
            "Url": {"Name": "Url", "Required": True, "PropertyType": "USER_INPUT"},
        },
        ConnectorAuthenticationConfiguration={
            "AuthenticationTypes": ["CUSTOM"],
            "CustomAuthenticationProperties": {"AuthenticationParameters": [
                {"Name": "ApiKey", "Required": True, "PropertyType": "SECRET", "PropertyLocation": "HEADER"},
            ]},
        },
        RestConfiguration={},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_connection_type(ConnectionType=name), "EntityNotFoundException"
    ))

    described = glue.describe_connection_type(ConnectionType=name)
    assert described["ConnectionType"] == name, (
        f"DescribeConnectionType named {described['ConnectionType']!r}, expected the registered type"
    )
    assert described["Description"] == _DESCRIPTION, (
        f"DescribeConnectionType Description is {described.get('Description')!r}"
    )
    auth_types = described["Capabilities"]["SupportedAuthenticationTypes"]
    assert auth_types == ["CUSTOM"], f"DescribeConnectionType authentication types are {auth_types!r}"

    items = _listed(glue, name)
    assert len(items) == 1, f"ListConnectionTypes listed the registered type {len(items)} times, expected 1"
    item = items[0]
    for member in ("ConnectionType", "Description", "Capabilities"):
        assert item.get(member) == described.get(member), (
            f"ListConnectionTypes {member} {item.get(member)!r} differs from "
            f"DescribeConnectionType {described.get(member)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
