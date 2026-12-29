"""batch-writer-flush-with-oversized-put-rejected-earlier-flush-kept."""
from __future__ import annotations

from boto3.dynamodb.table import BatchWriter
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-writer-flush-with-oversized-put-rejected-earlier-flush-kept"
GROUP = "sdk-batch"
SERVICES = ["dynamodb"]

_FLUSH = 25  # requests per BatchWriteItem the writer sends
_ITEM_LIMIT = 400 * 1024  # the largest item DynamoDB stores, in bytes
_HEAVY_KEY = "late-heavy"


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


def _refused(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; returning normally fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the writer was expected to raise a refusal, it returned {result!r}")


def _write_all(ddb, table: str, records: list) -> None:
    with BatchWriter(table, ddb, flush_amount=_FLUSH) as writer:
        for rec in records:
            writer.put_item(Item=rec)


def _record(key: str, body: str) -> dict:
    return {"pk": {"S": key}, "body": {"S": body}}


def _keys(ddb, table: str) -> dict:
    found: dict = {}
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        for item in page["Items"]:
            found[item["pk"]["S"]] = len(item["body"]["S"])
    return found


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A BatchWriter flush holding one put over 400 KB is refused whole with ValidationException and
    raises out of the writer; the flush before it stays stored, and the same flush trimmed lands.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchWriteItem.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-bwbig-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    early = [_record(f"early-{n:02d}", "small") for n in range(_FLUSH)]
    late_small = [_record(f"late-{n:02d}", "small") for n in range(_FLUSH - 1)]
    oversized = _record(_HEAVY_KEY, "x" * (_ITEM_LIMIT + 1024))
    # The oversized put is the request that fills the second buffer, so it rides that flush.
    code, message = _refused(lambda: _write_all(ddb, table, early + late_small + [oversized]))
    assert (code, message) == (
        "ValidationException", "Item size has exceeded the maximum allowed size"
    ), f"the flush holding an oversized put was refused with {code!r}: {message!r}"

    after_refusal = _keys(ddb, table)
    early_keys = {r["pk"]["S"] for r in early}
    assert set(after_refusal) == early_keys, (
        f"after the refusal the table holds {sorted(after_refusal)!r}; expected exactly the "
        f"{len(early_keys)} puts of the first flush and none of the refused one"
    )

    # The same second flush with the heavy put trimmed well under the limit.
    trimmed = _record(_HEAVY_KEY, "x" * 1024)
    _write_all(ddb, table, late_small + [trimmed])
    final = _keys(ddb, table)
    wanted = early_keys | {r["pk"]["S"] for r in late_small} | {_HEAVY_KEY}
    assert set(final) == wanted, (
        f"after the trimmed resend the table is missing {sorted(wanted - set(final))!r} and has "
        f"extra {sorted(set(final) - wanted)!r}"
    )
    assert final[_HEAVY_KEY] == 1024, (
        f"the trimmed put stored a body of {final[_HEAVY_KEY]} characters, expected 1024"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
