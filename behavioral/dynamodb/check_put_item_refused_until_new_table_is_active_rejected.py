"""put-item-refused-until-new-table-is-active-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-item-refused-until-new-table-is-active-rejected"
GROUP = "table-lifecycle"
SERVICES = ["dynamodb"]

_NOT_ACTIVE = ("ResourceNotFoundException", "Requested resource not found")
#: Writes attempted while the new table may still be CREATING; each is one PutItem.
_EARLY_ATTEMPTS = 20
#: Bounds the wait for an on-demand table with no indexes to report ACTIVE.
_ACTIVE_DEADLINE_S = 240.0


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _refusal(exc: ClientError) -> tuple[str, str]:
    err = exc.response["Error"]
    return err["Code"], err.get("Message", "")


def _gone(ddb, table: str) -> None:
    """Deletes the table once it can be deleted and waits until DescribeTable no longer finds it."""
    deadline = time.monotonic() + 240.0
    while True:
        try:
            ddb.delete_table(TableName=table)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A write to a newly created table may be refused only as ResourceNotFoundException, and a
    refused write stores nothing; once DescribeTable reports ACTIVE a write is accepted and
    readable, and the table holds exactly the accepted writes.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_CreateTable.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/WorkingWithTables.Basics.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-early-")
    created = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _gone(ddb, table))
    first_status = created["TableDescription"]["TableStatus"]
    assert first_status in ("CREATING", "ACTIVE"), (
        f"CreateTable answered TableStatus {first_status!r}, expected CREATING or ACTIVE"
    )

    refused: list[str] = []
    accepted: list[str] = []
    for i in range(_EARLY_ATTEMPTS):
        key = f"early-{i:02d}"
        try:
            ddb.put_item(TableName=table, Item={"id": {"S": key}, "n": {"N": str(i)}})
        except ClientError as exc:
            got = _refusal(exc)
            assert got == _NOT_ACTIVE, (
                f"PutItem {key!r} to the new table was refused with {got!r}, "
                f"expected {_NOT_ACTIVE!r}"
            )
            refused.append(key)
            time.sleep(1)  # the new table does not take writes yet; try the next key
            continue
        accepted.append(key)
        break

    deadline = time.monotonic() + _budget_s(ctx, _ACTIVE_DEADLINE_S)
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            break
        assert time.monotonic() < deadline, f"the table stayed {status!r} and never became ACTIVE"
        time.sleep(2)

    ddb.put_item(TableName=table, Item={"id": {"S": "after-active"}, "n": {"N": "-1"}})
    accepted.append("after-active")
    got = ddb.get_item(TableName=table, Key={"id": {"S": "after-active"}}, ConsistentRead=True)
    assert got.get("Item", {}).get("n") == {"N": "-1"}, (
        f"the write made once the table was ACTIVE read back as {got.get('Item')!r}"
    )

    stored: set[str] = set()
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        stored.update(item["id"]["S"] for item in page["Items"])
    assert stored == set(accepted), (
        f"the table holds {sorted(stored)!r}; only the accepted writes {sorted(accepted)!r} "
        f"may be stored, none of the refused ones {sorted(refused)!r}"
    )
    for key in refused:
        miss = ddb.get_item(TableName=table, Key={"id": {"S": key}}, ConsistentRead=True)
        assert "Item" not in miss, f"refused write {key!r} is readable: {miss['Item']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
