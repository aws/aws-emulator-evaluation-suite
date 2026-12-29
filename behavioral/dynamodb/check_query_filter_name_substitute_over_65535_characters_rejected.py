"""query-filter-name-substitute-over-65535-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-filter-name-substitute-over-65535-characters-rejected"
GROUP = "validation"
SERVICES = ["dynamodb"]

_LONGEST_NAME = 65535


def _code_and_message(call) -> tuple[str, str]:
    """The error a refused call raises, as (code, message); success is itself a failure."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, the call returned {str(result)[:300]!r}")


def _table_gone(ddb, name: str):
    def drop() -> None:
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
        )

    return drop


def _sort_keys(items: list[dict]) -> list[str]:
    return sorted(i["sk"]["N"] for i in items)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Query filter naming an attribute through a 65535-character substitute keeps only the
    matching items; a 65536-character substitute refuses the Query outright.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-behav-qfn-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "N"},
        ],
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_table_gone(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    long_name = "f" * _LONGEST_NAME
    rows = [("1", "amber"), ("2", "teal"), ("3", "amber"), ("4", None)]
    for sk, colour in rows:
        item = {"pk": {"S": "orders"}, "sk": {"N": sk}}
        if colour is not None:
            item[long_name] = {"S": colour}
        ddb.put_item(TableName=name, Item=item)

    query = {
        "TableName": name,
        "KeyConditionExpression": "pk = :p",
        "FilterExpression": "#c = :c",
        "ExpressionAttributeValues": {":p": {"S": "orders"}, ":c": {"S": "amber"}},
        "ConsistentRead": True,
    }
    kept = ddb.query(**query, ExpressionAttributeNames={"#c": long_name})
    assert _sort_keys(kept["Items"]) == ["1", "3"], (
        f"the {_LONGEST_NAME}-character filter name should keep sort keys 1 and 3; "
        f"kept {_sort_keys(kept['Items'])!r}"
    )
    assert (kept["Count"], kept["ScannedCount"]) == (2, 4), (
        f"Count/ScannedCount should be 2/4 for the filtered Query; got "
        f"{kept['Count']!r}/{kept['ScannedCount']!r}"
    )

    one_more = long_name + "f"
    got = _code_and_message(lambda: ddb.query(**query, ExpressionAttributeNames={"#c": one_more}))
    expected = (
        "ValidationException",
        f"Attribute name is too large, must be less than {_LONGEST_NAME + 1} bytes for key #c",
    )
    assert got == expected, f"a {len(one_more)}-character substitute gave {got!r}, expected {expected!r}"

    unfiltered = ddb.query(
        TableName=name, KeyConditionExpression="pk = :p",
        ExpressionAttributeValues={":p": {"S": "orders"}}, ConsistentRead=True,
    )
    assert _sort_keys(unfiltered["Items"]) == ["1", "2", "3", "4"], (
        f"all four items should remain after the refused Query; read {_sort_keys(unfiltered['Items'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
