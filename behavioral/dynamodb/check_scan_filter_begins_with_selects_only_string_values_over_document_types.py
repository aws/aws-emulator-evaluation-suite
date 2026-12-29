"""scan-filter-begins-with-selects-only-string-values-over-document-types."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scan-filter-begins-with-selects-only-string-values-over-document-types"
GROUP = "condition-expression-grammar"
SERVICES = ["dynamodb"]


def _remove(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _ids(ddb, table: str, expression: str, names: dict) -> set[str]:
    """Item ids a strongly consistent Scan with ``expression`` returns, across every page."""
    found: set[str] = set()
    request = {
        "TableName": table,
        "ConsistentRead": True,
        "FilterExpression": expression,
        "ExpressionAttributeNames": names,
        "ExpressionAttributeValues": {":p": {"S": "lamp"}},
    }
    while True:
        page = ddb.scan(**request)
        found.update(item["id"]["S"] for item in page["Items"])
        if "LastEvaluatedKey" not in page:
            return found
        request["ExclusiveStartKey"] = page["LastEvaluatedKey"]


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Scan FilterExpression begins_with keeps only items whose attribute is a String with the
    prefix: a Map, List or String Set holding that text is filtered out, NOT keeps exactly those,
    and a path into the Map's String member selects it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Scan.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-scanbw-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _remove(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    # Each non-string value holds the text "lamp" where a string reading of it would match.
    rows = {
        "as-string": {"S": "lamp-amber"},
        "as-map": {"M": {"lamp": {"S": "lamp-amber"}}},
        "as-list": {"L": [{"S": "lamp-amber"}]},
        "as-set": {"SS": ["lamp-amber", "lamp-teal"]},
        "other-string": {"S": "lantern-amber"},
    }
    for ident, value in rows.items():
        ddb.put_item(TableName=table, Item={"id": {"S": ident}, "info": value})

    names = {"#i": "info"}
    picked = _ids(ddb, table, "begins_with(#i, :p)", names)
    assert picked == {"as-string"}, f"begins_with on info selected {sorted(picked)!r}"

    negated = _ids(ddb, table, "NOT begins_with(#i, :p)", names)
    expected_not = {"as-map", "as-list", "as-set", "other-string"}
    assert negated == expected_not, (
        f"NOT begins_with on info selected {sorted(negated)!r}, expected {sorted(expected_not)!r}"
    )

    member = _ids(ddb, table, "begins_with(#i.#k, :p)", {"#i": "info", "#k": "lamp"})
    assert member == {"as-map"}, f"begins_with on the Map's String member selected {sorted(member)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
