"""query-projection-does-not-widen-the-1mb-page-past-the-items-read."""
from __future__ import annotations

import random
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-projection-does-not-widen-the-1mb-page-past-the-items-read"
GROUP = "query-paging"
SERVICES = ["dynamodb"]

_ITEMS = 40
_PAD = 40_000
_PARTITION = "ledger"
_SEED_ATTEMPTS = 20


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until it is gone; only not-found means already deleted."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _sort_key(i: int) -> str:
    return f"entry-{i:03d}"


def _write_all(ddb, pending: dict) -> None:
    """Resend UnprocessedItems with capped exponential backoff and full jitter until all land."""
    for attempt in range(_SEED_ATTEMPTS):
        pending = ddb.batch_write_item(RequestItems=pending).get("UnprocessedItems") or {}
        if not pending:
            return
        time.sleep(random.uniform(0, min(1.0, 0.05 * 2 ** attempt)))
    left = sum(len(v) for v in pending.values())
    raise AssertionError(f"seeding left {left} item(s) unprocessed")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Query's 1 MB page is measured on the items read, so projecting only the keys returns the same
    item count and LastEvaluatedKey as the full read, and paging still visits every item once.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Query.Pagination.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-qproj-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                              {"AttributeName": "sk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pad = "p" * _PAD
    for start in range(0, _ITEMS, 20):
        _write_all(ddb, {table: [
            {"PutRequest": {"Item": {"pk": {"S": _PARTITION}, "sk": {"S": _sort_key(i)}, "pad": {"S": pad}}}}
            for i in range(start, start + 20)
        ]})

    base = {"TableName": table, "KeyConditionExpression": "pk = :p",
            "ExpressionAttributeValues": {":p": {"S": _PARTITION}}, "ConsistentRead": True}
    full = ddb.query(**base)
    keys_only = ddb.query(**base, ProjectionExpression="pk, sk")

    assert 0 < full["Count"] < _ITEMS, (
        f"{_ITEMS} items of about {_PAD} bytes exceed 1 MB, yet the first full page held {full['Count']}"
    )
    assert keys_only["Count"] == full["Count"], (
        f"projecting only the keys gave a first page of {keys_only['Count']} items, the full read {full['Count']}"
    )
    want_lek = {"pk": {"S": _PARTITION}, "sk": {"S": _sort_key(full["Count"] - 1)}}
    assert full.get("LastEvaluatedKey") == want_lek, f"full read LastEvaluatedKey {full.get('LastEvaluatedKey')!r}"
    assert keys_only.get("LastEvaluatedKey") == want_lek, (
        f"keys-only read LastEvaluatedKey {keys_only.get('LastEvaluatedKey')!r}, expected {want_lek!r}"
    )
    shapes = {tuple(sorted(item)) for item in keys_only["Items"]}
    assert shapes == {("pk", "sk")}, f"the projected page carried attribute sets {shapes!r}"

    seen = [item["sk"]["S"] for item in keys_only["Items"]]
    cursor = keys_only["LastEvaluatedKey"]
    for _ in range(_ITEMS):
        page = ddb.query(**base, ProjectionExpression="pk, sk", ExclusiveStartKey=cursor)
        seen.extend(item["sk"]["S"] for item in page["Items"])
        cursor = page.get("LastEvaluatedKey")
        if not cursor:
            break
    assert seen == [_sort_key(i) for i in range(_ITEMS)], (
        f"paging the keys-only query visited {len(seen)} keys, {len(set(seen))} distinct; expected all {_ITEMS} in order"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
