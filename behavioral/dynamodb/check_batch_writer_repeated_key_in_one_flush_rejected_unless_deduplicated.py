"""batch-writer-repeated-key-in-one-flush-rejected-unless-deduplicated."""
from __future__ import annotations

from boto3.dynamodb.table import BatchWriter
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-writer-repeated-key-in-one-flush-rejected-unless-deduplicated"
GROUP = "sdk-batch"
SERVICES = ["dynamodb"]

_SPREAD = 60  # distinct keys: three flushes of at most 25 requests each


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


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the write was expected to be refused, yet it went through: {outcome!r}")


def _record(key: str, round_no: int) -> dict:
    return {"pk": {"S": key}, "round": {"N": str(round_no)}}


def _write(ddb, table: str, records: list, dedupe) -> None:
    with BatchWriter(table, ddb, overwrite_by_pkeys=dedupe) as writer:
        for rec in records:
            writer.put_item(Item=rec)


def _stored(ddb, table: str) -> dict:
    found: dict = {}
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        for item in page["Items"]:
            found[item["pk"]["S"]] = item["round"]["N"]
    return found


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A BatchWriter flush that repeats a key is refused whole with ValidationException; with
    overwrite_by_pkeys the same writes, across several flushes, all land with the last value.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchWriteItem.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-bwriter-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    clashing = [_record("twice", 1), _record("bystander", 1), _record("twice", 2)]
    code, message = _refusal(lambda: _write(ddb, table, clashing, None))
    assert (code, message) == (
        "ValidationException", "Provided list of item keys contains duplicates"
    ), f"a flush repeating one key was refused with {code!r}: {message!r}"
    assert _stored(ddb, table) == {}, (
        f"a refused flush must store none of its puts, found {_stored(ddb, table)!r}"
    )

    # The refused records again, with only deduplication by the key turned on.
    _write(ddb, table, clashing, ["pk"])
    resent = _stored(ddb, table)
    assert resent == {"twice": "2", "bystander": "1"}, (
        f"the deduplicated resend stored {resent!r}, expected twice=2 and bystander=1"
    )

    # Each key is put twice in a row; deduplication keeps only the later put in the buffer.
    keys = [f"key-{n:03d}" for n in range(_SPREAD)] + ["twice", "bystander"]
    records = []
    for key in keys:
        records.append(_record(key, 1))
        records.append(_record(key, 2))
    _write(ddb, table, records, ["pk"])

    stored = _stored(ddb, table)
    assert set(stored) == set(keys), (
        f"{len(stored)} keys stored, expected {len(keys)}; missing "
        f"{sorted(set(keys) - set(stored))!r}, extra {sorted(set(stored) - set(keys))!r}"
    )
    stale = {k: v for k, v in stored.items() if v != "2"}
    assert stale == {}, f"keys kept an earlier put instead of the last one: {stale!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
