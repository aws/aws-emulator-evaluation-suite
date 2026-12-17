"""execute-statement-index-select-past-gsi-read-capacity-names-index-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-statement-index-select-past-gsi-read-capacity-names-index-rejected"
GROUP = "capacity"
SERVICES = ["dynamodb"]

_INDEX = "by-group"
# About 370 KB, projected whole into the index.
_CARGO = "q" * 378_000
_INDEX_READ_CAP = 20
_INDEX_THROTTLE_TEXT = (
    "The level of configured provisioned throughput for one or more global secondary indexes "
    "of the table was exceeded. Consider increasing your provisioning level for the "
    "under-provisioned global secondary indexes with the UpdateTable API"
)


def _budget(ctx, want: float) -> float:
    rest = ctx.time_left()
    return want if rest is None else max(10.0, min(want, rest - 30.0))


def _until_active(ddb, table: str, budget_s: float) -> None:
    """Poll until the table and its index are both ACTIVE."""
    stop = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_table(TableName=table)["Table"]
        states = [desc["TableStatus"]] + [g["IndexStatus"] for g in desc.get("GlobalSecondaryIndexes", [])]
        if states == ["ACTIVE", "ACTIVE"]:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"table and index states were {states!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete(ddb, table: str, budget_s: float) -> None:
    """DeleteTable, then poll until DescribeTable answers ResourceNotFoundException."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            ddb.describe_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"table still described {budget_s:.0f}s after DeleteTable")
        time.sleep(2)


def _index_rows(client, table: str, group: str) -> list:
    return client.execute_statement(
        Statement=f'SELECT pk, cargo FROM "{table}"."{_INDEX}" WHERE grp = ?',
        Parameters=[{"S": group}],
    )["Items"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PartiQL SELECTs on a 1-RCU global secondary index are refused once past its read capacity,
    naming the index's own read limit, while a read of the same item on the base table still answers.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ThrottlingReason.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.select.html
    """
    ddb = ctx.client("dynamodb")
    # No SDK retries: a refusal reaches the check as sent.
    once = ctx.client("dynamodb", config=Config(retries={"total_max_attempts": 1}))
    table = ctx.unique_name("sim2real-esgsi-")
    unit = {"ReadCapacityUnits": 1, "WriteCapacityUnits": 1}

    made = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "grp", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "grp", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"},
            "ProvisionedThroughput": unit,
        }],
        BillingMode="PROVISIONED",
        ProvisionedThroughput=unit,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _delete(ddb, t, _budget(ctx, 120.0)))
    index_arn = f"{made['TableDescription']['TableArn']}/index/{_INDEX}"
    _until_active(ddb, table, _budget(ctx, 300.0))

    ddb.put_item(TableName=table, Item={"pk": {"S": "small"}, "grp": {"S": "g-small"}, "cargo": {"S": "s"}})
    ddb.put_item(TableName=table, Item={"pk": {"S": "large"}, "grp": {"S": "g-large"}, "cargo": {"S": _CARGO}})

    # Legal neighbour: an index SELECT of a small item answers once the index holds it.
    stop = time.monotonic() + _budget(ctx, 30.0)
    small = _index_rows(once, table, "g-small")
    while not small and time.monotonic() < stop:
        time.sleep(1)
        small = _index_rows(once, table, "g-small")
    assert small == [{"pk": {"S": "small"}, "cargo": {"S": "s"}}], (
        f"the index SELECT of the small item returned {small!r}"
    )

    want = [{"pk": {"S": "large"}, "cargo": {"S": _CARGO}}]
    refusal = None
    # Wait until the index holds the large item; a read there may already be the refusal.
    stop = time.monotonic() + _budget(ctx, 30.0)
    while True:
        try:
            rows = _index_rows(once, table, "g-large")
        except ClientError as exc:
            refusal = exc.response
            break
        if rows:
            assert rows == want, f"index SELECT of the large item returned {len(rows)} row(s), not the stored item"
            break
        if time.monotonic() > stop:
            raise AssertionError("the index SELECT of the large item stayed empty for 30s after PutItem")
        time.sleep(2)

    # Once visible, every index read returns the stored item or is the refusal.
    for _ in range(_INDEX_READ_CAP):
        if refusal is not None:
            break
        try:
            rows = _index_rows(once, table, "g-large")
        except ClientError as exc:
            refusal = exc.response
            break
        assert rows == want, f"index SELECT of the large item returned {len(rows)} row(s), not the stored item"
    assert refusal is not None, (
        f"{_INDEX_READ_CAP} index SELECTs of a ~370 KB item all answered on a 1-RCU index"
    )
    err = refusal["Error"]
    got = (err.get("Code"), err.get("Message"))
    assert got == ("ProvisionedThroughputExceededException", _INDEX_THROTTLE_TEXT), (
        f"the over-capacity index SELECT was refused with {got!r}"
    )
    reasons = [(r.get("reason"), r.get("resource") == index_arn) for r in refusal.get("ThrottlingReasons") or []]
    assert reasons == [("IndexReadProvisionedThroughputExceeded", True)], (
        f"ThrottlingReasons were {reasons!r} as (reason, names the index); expected one "
        "IndexReadProvisionedThroughputExceeded entry for the index"
    )

    # The base table's read capacity is its own: the same item still reads there.
    base = once.get_item(TableName=table, Key={"pk": {"S": "large"}}, ConsistentRead=True).get("Item")
    assert base == {"pk": {"S": "large"}, "grp": {"S": "g-large"}, "cargo": {"S": _CARGO}}, (
        f"the base-table read after the index refusal returned {sorted(base or {})!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
