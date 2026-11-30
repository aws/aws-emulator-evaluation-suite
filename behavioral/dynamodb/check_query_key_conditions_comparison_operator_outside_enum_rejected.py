"""query-key-conditions-comparison-operator-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-key-conditions-comparison-operator-outside-enum-rejected"
GROUP = "query-legacy-conditions"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {got!r}")


def _drop_table(ddb, name):
    """Delete ``name`` and wait until it is gone; only its not-found code counts as done."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _days(ddb, table, sort_op, *sort_values):
    """Sort-key values a consistent legacy KeyConditions query returns for flight ``FL-7``."""
    conditions = {"flight": {"ComparisonOperator": "EQ", "AttributeValueList": [{"S": "FL-7"}]}}
    conditions["leg"] = {
        "ComparisonOperator": sort_op,
        "AttributeValueList": [{"S": v} for v in sort_values],
    }
    page = ddb.query(TableName=table, KeyConditions=conditions, ConsistentRead=True)
    return [item["leg"]["S"] for item in page["Items"]]


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Legacy KeyConditions select by BEGINS_WITH and BETWEEN on the sort key, but a
    ComparisonOperator outside the modelled set is refused rather than read as some match.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-qkcop-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "flight", "AttributeType": "S"},
            {"AttributeName": "leg", "AttributeType": "S"},
        ],
        KeySchema=[
            {"AttributeName": "flight", "KeyType": "HASH"},
            {"AttributeName": "leg", "KeyType": "RANGE"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=table: _drop_table(ddb, n))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    for flight, leg in [("FL-7", "a1"), ("FL-7", "a2"), ("FL-7", "b1"), ("FL-9", "a1")]:
        ddb.put_item(TableName=table, Item={"flight": {"S": flight}, "leg": {"S": leg}})

    prefixed = _days(ddb, table, "BEGINS_WITH", "a")
    assert prefixed == ["a1", "a2"], f"BEGINS_WITH 'a' on FL-7 returned {prefixed!r}"
    ranged = _days(ddb, table, "BETWEEN", "a2", "b1")
    assert ranged == ["a2", "b1"], f"BETWEEN a2 and b1 on FL-7 returned {ranged!r}"

    got = _refusal(lambda: _days(ddb, table, "STARTS_WITH", "a"))
    want = (
        "ValidationException",
        "Value 'STARTS_WITH' at "
        "'keyConditions.leg.member.comparisonOperator' failed to satisfy constraint: "
        "Member must satisfy enum value set: "
        "[IN, NULL, BETWEEN, LT, NOT_CONTAINS, EQ, GT, NOT_NULL, NE, LE, BEGINS_WITH, GE, CONTAINS]",
    )
    assert got == want, f"ComparisonOperator STARTS_WITH: expected {want!r}, got {got!r}"

    still = _days(ddb, table, "BEGINS_WITH", "a")
    assert still == ["a1", "a2"], f"after the refused query BEGINS_WITH 'a' returned {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
