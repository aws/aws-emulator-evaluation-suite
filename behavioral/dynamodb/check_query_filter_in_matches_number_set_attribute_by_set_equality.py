"""query-filter-in-matches-number-set-attribute-by-set-equality."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-filter-in-matches-number-set-attribute-by-set-equality"
GROUP = "filter-expressions"
SERVICES = ["dynamodb"]


def _gone_on_not_found(undo):
    """Cleanup that runs ``undo``; only ResourceNotFoundException means already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Query FilterExpression IN over a number-set attribute keeps exactly the items whose set
    equals a listed set by value, whatever the member order or numeric spelling; a subset,
    a superset and a string set with the same digits are filtered out after being read.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-qins-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "lot", "AttributeType": "S"},
            {"AttributeName": "seq", "AttributeType": "N"},
        ],
        KeySchema=[
            {"AttributeName": "lot", "KeyType": "HASH"},
            {"AttributeName": "seq", "KeyType": "RANGE"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_on_not_found(lambda: _drop_table(ddb, table)))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    sizes = {
        1: {"NS": ["12", "30"]},
        2: {"NS": ["30", "12.0"]},
        3: {"NS": ["12"]},
        4: {"NS": ["12", "30", "44"]},
        5: {"SS": ["12", "30"]},
        6: {"NS": ["7", "8"]},
        7: {"NS": ["8", "7"]},
    }
    for seq, value in sizes.items():
        ddb.put_item(TableName=table, Item={
            "lot": {"S": "lot-a"}, "seq": {"N": str(seq)}, "sizes": value,
        })
    ddb.put_item(TableName=table, Item={"lot": {"S": "lot-b"}, "seq": {"N": "1"}, "sizes": {"NS": ["12", "30"]}})

    matched, scanned = [], 0
    kwargs = {
        "TableName": table,
        "KeyConditionExpression": "lot = :lot",
        "FilterExpression": "sizes IN (:pair, :other)",
        "ExpressionAttributeValues": {
            ":lot": {"S": "lot-a"},
            ":pair": {"NS": ["30", "12"]},
            ":other": {"NS": ["7", "8"]},
        },
        "ConsistentRead": True,
    }
    while True:
        page = ddb.query(**kwargs)
        matched += [int(item["seq"]["N"]) for item in page["Items"]]
        scanned += page["ScannedCount"]
        if "LastEvaluatedKey" not in page:
            break
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]

    assert sorted(matched) == [1, 2, 6, 7], (
        f"IN over the number sets kept seq {sorted(matched)!r}, expected [1, 2, 6, 7]"
    )
    assert scanned == len(sizes), f"the query read {scanned!r} items of the partition, expected {len(sizes)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
