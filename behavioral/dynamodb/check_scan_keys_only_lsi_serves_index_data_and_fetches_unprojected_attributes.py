"""scan-keys-only-lsi-serves-index-data-and-fetches-unprojected-attributes."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scan-keys-only-lsi-serves-index-data-and-fetches-unprojected-attributes"
GROUP = "local-secondary-index"
SERVICES = ["dynamodb"]

_LSI = "by-shelf"


def _remove_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _by_sort_key(items: list) -> dict:
    return {i["slot"]["S"]: i for i in items}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A Scan of a KEYS_ONLY local secondary index returns every item the index holds with only
    key attributes, skips items lacking the index sort key, and Select=ALL_ATTRIBUTES or a
    ProjectionExpression naming an unprojected attribute fetches it from the table.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/LSI.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-lsiscan-")

    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[
            {"AttributeName": "aisle", "AttributeType": "S"},
            {"AttributeName": "slot", "AttributeType": "S"},
            {"AttributeName": "shelf", "AttributeType": "N"},
        ],
        KeySchema=[
            {"AttributeName": "aisle", "KeyType": "HASH"},
            {"AttributeName": "slot", "KeyType": "RANGE"},
        ],
        LocalSecondaryIndexes=[{
            "IndexName": _LSI,
            "KeySchema": [
                {"AttributeName": "aisle", "KeyType": "HASH"},
                {"AttributeName": "shelf", "KeyType": "RANGE"},
            ],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, name))
    ddb.get_waiter("table_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    rows = [
        {"aisle": {"S": "A1"}, "slot": {"S": "s1"}, "shelf": {"N": "3"}, "label": {"S": "jar"}},
        {"aisle": {"S": "A1"}, "slot": {"S": "s2"}, "shelf": {"N": "1"}, "label": {"S": "tin"}},
        {"aisle": {"S": "B7"}, "slot": {"S": "s3"}, "shelf": {"N": "2"}, "label": {"S": "box"}},
        {"aisle": {"S": "B7"}, "slot": {"S": "s4"}, "label": {"S": "bag"}},
    ]
    for row in rows:
        ddb.put_item(TableName=name, Item=row)

    table_scan = ddb.scan(TableName=name, ConsistentRead=True)
    assert sorted(_by_sort_key(table_scan["Items"])) == ["s1", "s2", "s3", "s4"], (
        f"a Scan of the table returned {table_scan['Items']!r}"
    )

    plain = ddb.scan(TableName=name, IndexName=_LSI, ConsistentRead=True)
    seen = _by_sort_key(plain["Items"])
    assert sorted(seen) == ["s1", "s2", "s3"], (
        f"a Scan of the index returned slots {sorted(seen)!r}; the item without 'shelf' must be absent"
    )
    assert plain["Count"] == 3 and plain["ScannedCount"] == 3, (
        f"index Scan Count/ScannedCount were {plain['Count']!r}/{plain['ScannedCount']!r}, expected 3/3"
    )
    for slot, item in seen.items():
        assert sorted(item) == ["aisle", "shelf", "slot"], (
            f"index Scan item {slot!r} carried {sorted(item)!r}; a KEYS_ONLY index holds only keys"
        )

    fetched = _by_sort_key(ddb.scan(
        TableName=name, IndexName=_LSI, Select="ALL_ATTRIBUTES", ConsistentRead=True
    )["Items"])
    assert sorted(fetched) == ["s1", "s2", "s3"], (
        f"Select=ALL_ATTRIBUTES on the index returned slots {sorted(fetched)!r}"
    )
    want_labels = {"s1": "jar", "s2": "tin", "s3": "box"}
    got_labels = {s: i.get("label", {}).get("S") for s, i in fetched.items()}
    assert got_labels == want_labels, (
        f"Select=ALL_ATTRIBUTES labels were {got_labels!r}, expected the table's {want_labels!r}"
    )

    named = _by_sort_key(ddb.scan(
        TableName=name, IndexName=_LSI, ConsistentRead=True,
        ProjectionExpression="slot, label",
    )["Items"])
    assert {s: sorted(i) for s, i in named.items()} == {
        "s1": ["label", "slot"], "s2": ["label", "slot"], "s3": ["label", "slot"],
    }, f"a ProjectionExpression Scan of the index returned {named!r}"
    assert {s: i["label"]["S"] for s, i in named.items()} == want_labels, (
        f"the projected labels were {named!r}"
    )

    ddb.update_item(
        TableName=name, Key={"aisle": {"S": "B7"}, "slot": {"S": "s4"}},
        UpdateExpression="SET shelf = :n", ExpressionAttributeValues={":n": {"N": "5"}},
    )
    deadline = time.monotonic() + 30
    while True:
        after = _by_sort_key(ddb.scan(TableName=name, IndexName=_LSI, ConsistentRead=True)["Items"])
        if "s4" in after:
            break
        assert time.monotonic() < deadline, f"s4 never entered the index: {sorted(after)!r}"
        time.sleep(1)
    assert after["s4"] == {"aisle": {"S": "B7"}, "slot": {"S": "s4"}, "shelf": {"N": "5"}}, (
        f"the item given a shelf appears in the index as {after['s4']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
