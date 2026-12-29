"""batch-writer-overwrite-by-pkeys-applies-last-request-per-named-key."""
from __future__ import annotations

from boto3.dynamodb.table import BatchWriter
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-writer-overwrite-by-pkeys-applies-last-request-per-named-key"
GROUP = "sdk-batch"
SERVICES = ["dynamodb"]

# (op, pk, sk, label) in the order handed to the writer; "del" carries no label.
_FULL_KEY_STEPS = [
    ("put", "north", 1, "first"),
    ("put", "north", 1, "second"),
    ("put", "north", 2, "doomed"),
    ("del", "north", 2, None),
    ("del", "north", 3, None),
    ("put", "north", 3, "revived"),
    ("put", "north", 4, "replaced"),
    ("del", "north", 4, None),
    ("put", "south", 1, "other-partition"),
    ("put", "north", 5, "sibling"),
]
# Items present before the writer runs: one the writer deletes then re-puts, one it deletes.
_SEEDED = [("north", 3, "seed"), ("north", 4, "seed")]
# Two different items that share only the partition key value.
_PK_ONLY_STEPS = [
    ("put", "east", 1, "older"),
    ("put", "east", 2, "newer"),
]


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


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _key(pk: str, sk: int) -> dict:
    return {"pk": {"S": pk}, "sk": {"N": str(sk)}}


def _send(ddb, table: str, steps: list, dedupe: list) -> None:
    with BatchWriter(table, ddb, overwrite_by_pkeys=dedupe) as writer:
        for op, pk, sk, label in steps:
            if op == "put":
                writer.put_item(Item={**_key(pk, sk), "label": {"S": label}})
            else:
                writer.delete_item(Key=_key(pk, sk))


def _expected(start: dict, steps: list, dedupe: list) -> dict:
    """The table after the buffered requests, the last one per ``dedupe`` value kept."""
    last: dict = {}
    for step in steps:
        values = tuple({"pk": step[1], "sk": step[2]}[name] for name in dedupe)
        last.pop(values, None)
        last[values] = step
    state = dict(start)
    for op, pk, sk, label in last.values():
        if op == "put":
            state[(pk, sk)] = label
        else:
            state.pop((pk, sk), None)
    return state


def _contents(ddb, table: str) -> dict:
    found: dict = {}
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        for item in page["Items"]:
            found[(item["pk"]["S"], int(item["sk"]["N"]))] = item["label"]["S"]
    return found


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A BatchWriter with overwrite_by_pkeys sends only the last put or delete per named key, so the
    table holds exactly that outcome; naming only the partition key drops an earlier distinct item.

    Reference: https://docs.aws.amazon.com/boto3/latest/reference/services/dynamodb/table/batch_writer.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchWriteItem.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-bwlast-")
    ddb.create_table(
        TableName=table,
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "N"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    for pk, sk, label in _SEEDED:
        ddb.put_item(TableName=table, Item={**_key(pk, sk), "label": {"S": label}})
    seeded = {(pk, sk): label for pk, sk, label in _SEEDED}
    assert _contents(ddb, table) == seeded, "the seeded items were not read back as written"

    # A put and a delete of one key in a single BatchWriteItem would be refused as duplicates,
    # so this flush succeeding already shows only one request per key was sent.
    _send(ddb, table, _FULL_KEY_STEPS, ["pk", "sk"])
    after_full = _contents(ddb, table)
    want_full = _expected(seeded, _FULL_KEY_STEPS, ["pk", "sk"])
    assert after_full == want_full, (
        f"after deduplicating on pk and sk the table holds {sorted(after_full.items())!r}, "
        f"expected {sorted(want_full.items())!r}"
    )
    assert after_full.get(("north", 1)) == "second", (
        f"the later of two puts did not win: {after_full.get(('north', 1))!r}"
    )
    for gone in (("north", 2), ("north", 4)):
        assert gone not in after_full, f"a key whose last request was a delete is present: {gone!r}"
    assert after_full.get(("north", 3)) == "revived", (
        f"a put after a delete of a stored item left {after_full.get(('north', 3))!r}"
    )

    # Deduplicating on the partition key alone treats two distinct items as one request.
    _send(ddb, table, _PK_ONLY_STEPS, ["pk"])
    after_pk = _contents(ddb, table)
    want_pk = _expected(after_full, _PK_ONLY_STEPS, ["pk"])
    assert after_pk == want_pk, (
        f"after deduplicating on pk alone the table holds {sorted(after_pk.items())!r}, "
        f"expected {sorted(want_pk.items())!r}"
    )
    assert ("east", 1) not in after_pk and after_pk.get(("east", 2)) == "newer", (
        f"items under partition 'east': {sorted(k for k in after_pk if k[0] == 'east')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
