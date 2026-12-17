"""batch-write-item-fresh-5-wcu-table-with-gsi-absorbs-four-concurrent-full-batches."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-item-fresh-5-wcu-table-with-gsi-absorbs-four-concurrent-full-batches"
GROUP = "batch"
SERVICES = ["dynamodb"]

_UNITS = 5
_WRITERS = 4
_PER_CALL = 25
_INDEX = "by-shard"
_FILLER = "f" * 260  # keeps every item near 300 bytes, under the 1 KB write unit
_ACCRUAL_S = 25  # 5 WCU unused for 20 s banks the 100 units the batches need, with margin


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx) -> bool:
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _expired(ctx, message: str) -> None:
    """Raise for a lapsed wait: TimeoutError when the run budget ended it, else AssertionError."""
    if _budget_spent(ctx):
        raise TimeoutError(message)
    raise AssertionError(message)


def _wait_active(ctx, ddb, table: str, cap_s: float = 300.0) -> dict:
    """The table description once the table and every index read ACTIVE."""
    budget_s = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        last = ddb.describe_table(TableName=table)["Table"]
        indexes = last["GlobalSecondaryIndexes"]
        if last["TableStatus"] == "ACTIVE" and all(i["IndexStatus"] == "ACTIVE" for i in indexes):
            return last
        time.sleep(2)
    _expired(ctx, f"table and index not ACTIVE within {budget_s:.0f}s; last status {last!r}")


def _put(key: int) -> dict:
    return {
        "PutRequest": {
            "Item": {
                "pk": {"S": f"order-{key:03d}"},
                "shard": {"S": f"s{key % 10}"},
                "body": {"S": _FILLER},
            }
        }
    }


def _table_keys(ddb, table: str) -> list[str]:
    keys: list[str] = []
    page_args: dict = {}
    while True:
        page = ddb.scan(
            TableName=table, ConsistentRead=True, ProjectionExpression="pk", **page_args
        )
        keys += [item["pk"]["S"] for item in page["Items"]]
        if "LastEvaluatedKey" not in page:
            return keys
        page_args = {"ExclusiveStartKey": page["LastEvaluatedKey"]}


def _index_count(ddb, table: str) -> int:
    total = 0
    page_args: dict = {}
    while True:
        page = ddb.scan(TableName=table, IndexName=_INDEX, Select="COUNT", **page_args)
        total += page["Count"]
        if "LastEvaluatedKey" not in page:
            return total
        page_args = {"ExclusiveStartKey": page["LastEvaluatedKey"]}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Burst capacity lets a 5 WCU table with a 5 WCU index, idle for 25 s after ACTIVE, take
    four concurrent 25-item batches whole: every call returns an empty UnprocessedItems and all 100 items land.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/burst-adaptive-capacity.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchWriteItem.html
    """
    admin = ctx.client("dynamodb")
    # No SDK retries, so a throttled or partial call is seen as AWS answered it.
    ddb = ctx.client(
        "dynamodb", config=Config(retries={"total_max_attempts": 1, "mode": "standard"})
    )
    table = ctx.unique_name("sim2real-ddb-burst-")
    units = {"ReadCapacityUnits": _UNITS, "WriteCapacityUnits": _UNITS}

    admin.create_table(
        TableName=table,
        BillingMode="PROVISIONED",
        ProvisionedThroughput=units,
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "shard", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[
            {
                "IndexName": _INDEX,
                "KeySchema": [{"AttributeName": "shard", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "ALL"},
                "ProvisionedThroughput": units,
            }
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: admin.delete_table(TableName=table), "ResourceNotFoundException")
    )

    described = _wait_active(ctx, admin, table)
    table_units = described["ProvisionedThroughput"]
    index_units = described["GlobalSecondaryIndexes"][0]["ProvisionedThroughput"]
    observed = (
        table_units["ReadCapacityUnits"],
        table_units["WriteCapacityUnits"],
        index_units["ReadCapacityUnits"],
        index_units["WriteCapacityUnits"],
    )
    assert observed == (_UNITS,) * 4, (
        f"table and index must be provisioned at {_UNITS} RCU / {_UNITS} WCU each, "
        f"DescribeTable read {observed!r}"
    )

    # fixed-wait: burst accrual. Burst capacity banks unused provisioned throughput for up to
    # 300 s, and nothing reports the bank, so the table idles until 5 WCU x 20 s = 100 units.
    time.sleep(_ACCRUAL_S)

    batches = [[_put(w * _PER_CALL + i) for i in range(_PER_CALL)] for w in range(_WRITERS)]

    def write(batch):
        return ddb.batch_write_item(RequestItems={table: batch}, ReturnConsumedCapacity="INDEXES")

    with ThreadPoolExecutor(max_workers=_WRITERS) as pool:
        responses = list(pool.map(write, batches))

    for n, resp in enumerate(responses):
        status = resp["ResponseMetadata"]["HTTPStatusCode"]
        assert status == 200, f"batch {n} answered HTTP {status!r}, expected 200"
        residue = resp["UnprocessedItems"]
        assert residue == {}, (
            f"batch {n}: burst capacity must absorb the write, so UnprocessedItems must be empty; "
            f"{len(residue.get(table, []))} of {_PER_CALL} requests came back unprocessed"
        )
        consumed = resp["ConsumedCapacity"]
        assert len(consumed) == 1 and consumed[0]["TableName"] == table, (
            f"batch {n}: ConsumedCapacity must hold one entry for the table, got {consumed!r}"
        )
        arms = (
            consumed[0]["CapacityUnits"],
            consumed[0]["Table"]["CapacityUnits"],
            consumed[0]["GlobalSecondaryIndexes"][_INDEX]["CapacityUnits"],
        )
        assert arms == (2.0 * _PER_CALL, 1.0 * _PER_CALL, 1.0 * _PER_CALL), (
            f"batch {n}: {_PER_CALL} sub-1 KB puts cost one write unit each on the table and on "
            f"the index; (total, table, index) read {arms!r}"
        )

    expected = sorted(f"order-{k:03d}" for k in range(_WRITERS * _PER_CALL))
    landed = sorted(_table_keys(ddb, table))
    assert landed == expected, (
        f"a consistent Scan must return exactly the {len(expected)} written keys; got "
        f"{len(landed)} keys, symmetric difference {sorted(set(landed) ^ set(expected))[:10]!r}"
    )

    # Index reads are eventually consistent: poll until the index holds every item.
    budget_s = _budget_s(ctx, 60.0)
    deadline = time.monotonic() + budget_s
    while (indexed := _index_count(ddb, table)) != len(expected):
        if time.monotonic() >= deadline:
            _expired(
                ctx,
                f"the index must converge to {len(expected)} items within "
                f"{budget_s:.0f}s, last Scan counted {indexed!r}",
            )
        time.sleep(1)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
