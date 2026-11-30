"""scan-filter-comparison-operator-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'scan-filter-comparison-operator-outside-enum-rejected'
GROUP = 'legacy-scan-filter'
SERVICES = ['dynamodb']


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success is a failure of its own."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"Scan was expected to be refused but was accepted: {answer!r}")


def _drop_table(ddb, table: str) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 100}
    )


def _scan_titles(ddb, table: str, operator: str) -> set[str]:
    found: set[str] = set()
    pages = ddb.get_paginator("scan").paginate(
        TableName=table, ConsistentRead=True,
        ScanFilter={"title": {"ComparisonOperator": operator,
                              "AttributeValueList": [{"S": "river"}]}},
    )
    for page in pages:
        found.update(item["title"]["S"] for item in page["Items"])
    return found


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A legacy ScanFilter naming STARTS_WITH, which is not a ComparisonOperator, is refused,
    while BEGINS_WITH on the same attribute returns exactly the items with that prefix.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-scanop-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "title", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "title", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    for title in ("riverbank", "river", "riverside", "lakeshore", "Riverton"):
        ddb.put_item(TableName=table, Item={"title": {"S": title}})

    got = _refusal(lambda: _scan_titles(ddb, table, "STARTS_WITH"))
    assert got == (
        "ValidationException",
        "Value 'STARTS_WITH' at 'scanFilter.title.member.comparisonOperator' failed to satisfy "
        "constraint: Member must satisfy enum value set: [IN, NULL, BETWEEN, LT, NOT_CONTAINS, EQ, "
        "GT, NOT_NULL, NE, LE, BEGINS_WITH, GE, CONTAINS]",
    ), f"ComparisonOperator STARTS_WITH gave {got!r}"

    matched = _scan_titles(ddb, table, "BEGINS_WITH")
    assert matched == {"riverbank", "river", "riverside"}, (
        f"BEGINS_WITH 'river' matched {sorted(matched)!r}, expected the three lowercase titles"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
