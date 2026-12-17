"""query-filter-in-on-binary-set-selects-equal-sets-only."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-filter-in-on-binary-set-selects-equal-sets-only"
GROUP = "filter-expression"
SERVICES = ["dynamodb"]


def _drop(ddb, name: str, budget_s: float) -> None:
    """Delete the table and wait for DescribeTable to stop finding it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    until = time.monotonic() + budget_s
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > until:
            raise AssertionError(f"{name!r} survived {budget_s:.0f}s after DeleteTable")
        time.sleep(2)


def _filtered(ddb, table: str, values: dict) -> tuple[list[str], int]:
    """Sort keys the IN filter keeps across every page, and the total items scanned."""
    kept: list[str] = []
    scanned = 0
    request = {
        "TableName": table,
        "KeyConditionExpression": "pk = :p",
        "FilterExpression": "#d IN (:first, :second)",
        "ExpressionAttributeNames": {"#d": "digest"},
        "ExpressionAttributeValues": {":p": {"S": "batch"}, **values},
        "ConsistentRead": True,
    }
    while True:
        page = ddb.query(**request)
        kept.extend(item["sk"]["S"] for item in page["Items"])
        scanned += page["ScannedCount"]
        if "LastEvaluatedKey" not in page:
            return sorted(kept), scanned
        request["ExclusiveStartKey"] = page["LastEvaluatedKey"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Query FilterExpression `digest IN (...)` keeps an item whose Binary Set equals a listed set
    in any member order, and drops a subset, a superset, a List of the same bytes and an absent one.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-qinbs-")
    budget = max(30.0, (ctx.time_left() or 300.0) - 60.0)
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "S"},
        ],
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop(ddb, t, budget))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    rows = {
        "pair": {"digest": {"BS": [b"\x5a", b"\xe0\x01"]}},
        "single": {"digest": {"BS": [b"\x5a"]}},
        "triple": {"digest": {"BS": [b"\x5a", b"\xe0\x01", b"\x7f"]}},
        "as-list": {"digest": {"L": [{"B": b"\x5a"}, {"B": b"\xe0\x01"}]}},
        "bare": {},
    }
    for sk, attrs in rows.items():
        ddb.put_item(TableName=table, Item={"pk": {"S": "batch"}, "sk": {"S": sk}, **attrs})

    # The equal set is listed with its members reversed; the other candidate matches nothing.
    kept, scanned = _filtered(ddb, table, {
        ":first": {"BS": [b"\x09"]},
        ":second": {"BS": [b"\xe0\x01", b"\x5a"]},
    })
    assert kept == ["pair"], f"IN (unrelated, reordered pair) kept {kept!r}, expected only 'pair'"
    assert scanned == len(rows), f"the filter scanned {scanned} items, expected all {len(rows)}"

    # Listing the one-member set as well admits that item too, and nothing else.
    kept, _ = _filtered(ddb, table, {
        ":first": {"BS": [b"\x5a"]},
        ":second": {"BS": [b"\x5a", b"\xe0\x01"]},
    })
    assert kept == ["pair", "single"], (
        f"IN (single, pair) kept {kept!r}, expected 'pair' and 'single'"
    )

    # Neither candidate equals any stored value: a String Set of the same text is not a Binary Set.
    kept, scanned = _filtered(ddb, table, {
        ":first": {"SS": ["Z"]},
        ":second": {"BS": [b"\x5a", b"\xe0\x01", b"\x7f", b"\x80"]},
    })
    assert kept == [], f"IN (string set, larger binary set) kept {kept!r}, expected none"
    assert scanned == len(rows), f"the empty filter result scanned {scanned} items, expected {len(rows)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
