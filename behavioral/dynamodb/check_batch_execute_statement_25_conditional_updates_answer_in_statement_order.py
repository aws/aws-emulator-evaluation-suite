"""batch-execute-statement-25-conditional-updates-answer-in-statement-order."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-execute-statement-25-conditional-updates-answer-in-statement-order"
GROUP = "partiql-batch"
SERVICES = ["dynamodb"]

_N = 25
_STRIDE = 7  # coprime with 25, so slot i -> row (7 * i) % 25 visits every row once, out of key order


def _row(n: int) -> str:
    return f"row-{n:02d}"


def _target(slot: int) -> int:
    return (_STRIDE * slot) % _N


def _misses(slot: int) -> bool:
    """Slots whose condition names a version the row does not hold."""
    return slot % 4 == 1


def _drop(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _seed(ddb, table: str) -> None:
    """Write every row at version 1 with a seed value; unprocessed puts are resent a few times."""
    pending = {table: [
        {"PutRequest": {"Item": {"pk": {"S": _row(n)}, "ver": {"N": "1"}, "val": {"S": "seed"}}}}
        for n in range(_N)
    ]}
    for attempt in range(6):
        pending = ddb.batch_write_item(RequestItems=pending).get("UnprocessedItems") or {}
        if not pending:
            return
        time.sleep(min(2.0, 0.25 * 2 ** attempt))
    raise AssertionError(f"seeding left {len(pending.get(table, []))} puts unprocessed")


def _stored(ddb, table: str) -> dict:
    """pk -> val over the whole table, strongly consistent."""
    out: dict = {}
    kwargs = {"TableName": table, "ConsistentRead": True}
    while True:
        page = ddb.scan(**kwargs)
        for item in page["Items"]:
            out[item["pk"]["S"]] = item["val"]["S"]
        if "LastEvaluatedKey" not in page:
            return out
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A full 25-statement PartiQL batch of conditional updates answers one response per statement in
    the order sent: each failed condition sits in its own slot with its own item, the rest apply.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BestPractices_ConditionalBatchUpdate.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bes-order-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop(ddb, t))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    _seed(ddb, table)

    statements = [
        {
            "Statement": f'UPDATE "{table}" SET val = ? WHERE pk = ? AND ver = ?',
            "Parameters": [
                {"S": f"slot-{slot:02d}"},
                {"S": _row(_target(slot))},
                {"N": "9" if _misses(slot) else "1"},
            ],
            "ReturnValuesOnConditionCheckFailure": "ALL_OLD",
        }
        for slot in range(_N)
    ]
    responses = ddb.batch_execute_statement(Statements=statements)["Responses"]
    assert len(responses) == _N, f"{_N} statements produced {len(responses)} responses"

    for slot, answer in enumerate(responses):
        row = _row(_target(slot))
        if _misses(slot):
            err = answer.get("Error")
            assert err is not None, f"slot {slot} ({row}, wrong version) carries no Error: {answer!r}"
            assert (err.get("Code"), err.get("Message")) == (
                "ConditionalCheckFailed", "The conditional request failed"
            ), f"slot {slot} error was {err.get('Code')!r} {err.get('Message')!r}"
            want = {"pk": {"S": row}, "ver": {"N": "1"}, "val": {"S": "seed"}}
            assert err.get("Item") == want, (
                f"slot {slot} must return the item its own statement named ({row}); got {err.get('Item')!r}"
            )
        else:
            assert "Error" not in answer, f"slot {slot} ({row}, matching version) failed: {answer!r}"

    expected = {
        _row(_target(slot)): ("seed" if _misses(slot) else f"slot-{slot:02d}") for slot in range(_N)
    }
    got = _stored(ddb, table)
    wrong = {k: (got.get(k), v) for k, v in expected.items() if got.get(k) != v}
    assert not wrong and set(got) == set(expected), (
        f"after the batch {len(wrong)} rows differ (row: (stored, expected)): {wrong!r}; "
        f"unexpected rows {sorted(set(got) - set(expected))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
