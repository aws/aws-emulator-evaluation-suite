"""registered-rest-connection-type-describes-its-rest-configuration-member-by-member."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "registered-rest-connection-type-describes-its-rest-configuration-member-by-member"
GROUP = "connection-type"
SERVICES = ["glue"]

_PAGED_SOURCE = {
    "RequestMethod": "GET",
    "RequestPath": "/v2/orders",
    "ResponseConfiguration": {"ResultPath": "$.data.orders", "ErrorPath": "$.fault"},
    "PaginationConfiguration": {
        "CursorConfiguration": {
            "NextPage": {
                "Key": "page_token",
                "PropertyLocation": "QUERY_PARAM",
                "Value": {"ContentPath": "$.data.next_token"},
            }
        }
    },
}
_HEALTH_ENDPOINT = {"RequestMethod": "GET", "RequestPath": "/v2/ping"}
_ENTITIES = {
    "orders": {
        "SourceConfiguration": {
            "RequestMethod": "GET",
            "RequestPath": "/v2/orders",
            "ResponseConfiguration": {"ResultPath": "$.data.orders"},
        },
        "Schema": {
            "order_id": {"Name": "order_id", "FieldDataType": "STRING"},
            "quantity": {"Name": "quantity", "FieldDataType": "BIGINT"},
            "placed_at": {"Name": "placed_at", "FieldDataType": "TIMESTAMP"},
        },
    }
}


def _undo_unless_gone(undo, *gone_codes: str):
    """Teardown that treats only ``gone_codes`` as already deleted and raises on anything else."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A REST connection type registered with a global source, a validation endpoint and an
    entity reads back from DescribeConnectionType with each RestConfiguration member as given.
    """
    glue = ctx.client("glue")
    type_name = "REST-" + ctx.unique_name("sim2real-orders-").upper().replace("_", "-")
    description = "orders feed read over a cursor-paged REST source"
    secret_header = {"Required": True, "PropertyType": "SECRET", "PropertyLocation": "HEADER"}

    glue.register_connection_type(
        ConnectionType=type_name,
        IntegrationType="REST",
        Description=description,
        ConnectionProperties={
            "Url": {"Name": "Url", "Required": True, "PropertyType": "USER_INPUT",
                    "DefaultValue": "https://orders.example.com"},
        },
        ConnectorAuthenticationConfiguration={
            "AuthenticationTypes": ["BASIC"],
            "BasicAuthenticationProperties": {
                "Username": {"Name": "Username", **secret_header},
                "Password": {"Name": "Password", **secret_header},
            },
        },
        RestConfiguration={
            "GlobalSourceConfiguration": _PAGED_SOURCE,
            "ValidationEndpointConfiguration": _HEALTH_ENDPOINT,
            "EntityConfigurations": _ENTITIES,
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_undo_unless_gone(
        lambda: glue.delete_connection_type(ConnectionType=type_name), "EntityNotFoundException"
    ))

    described = glue.describe_connection_type(ConnectionType=type_name)
    assert described["ConnectionType"] == type_name, (
        f"DescribeConnectionType named {described.get('ConnectionType')!r}, not the registered type"
    )
    assert described["Description"] == description, (
        f"Description read back as {described.get('Description')!r}, expected {description!r}"
    )
    rest = described["RestConfiguration"]
    assert rest["GlobalSourceConfiguration"] == _PAGED_SOURCE, (
        f"GlobalSourceConfiguration read back as {rest.get('GlobalSourceConfiguration')!r}, "
        f"expected {_PAGED_SOURCE!r}"
    )
    assert rest["ValidationEndpointConfiguration"] == _HEALTH_ENDPOINT, (
        f"ValidationEndpointConfiguration read back as {rest.get('ValidationEndpointConfiguration')!r}, "
        f"expected {_HEALTH_ENDPOINT!r}"
    )
    assert set(rest["EntityConfigurations"]) == {"orders"}, (
        f"EntityConfigurations keys were {sorted(rest['EntityConfigurations'])!r}, expected ['orders']"
    )
    orders = rest["EntityConfigurations"]["orders"]
    assert orders["SourceConfiguration"] == _ENTITIES["orders"]["SourceConfiguration"], (
        f"the orders entity source read back as {orders.get('SourceConfiguration')!r}"
    )
    assert orders["Schema"] == _ENTITIES["orders"]["Schema"], (
        f"the orders entity schema read back as {orders.get('Schema')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
