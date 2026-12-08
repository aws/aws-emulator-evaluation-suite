"""put-item-before-a-new-table-is-active-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-item-before-a-new-table-is-active-rejected"
GROUP = "table-lifecycle"
SERVICES = ["dynamodb"]

_NOT_FOUND = ("ResourceNotFoundException", "Requested resource not found")
# What _put answers for an accepted write: no AWS error code is bracketed.
_ACCEPTED = ("<accepted>", "")


def _await_active(ddb, table: str, budget_s: float = 120.0) -> None:
    """Poll DescribeTable until the table reports ACTIVE; raises with the last status otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"table still {status!r} after {budget_s} s")
        time.sleep(1.0)


def _drop_table(ddb, table: str) -> None:
    """Delete the table once it is ACTIVE (a CREATING table refuses the delete), then wait it out."""
    try:
        _await_active(ddb, table)
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _put(ddb, table: str, label: str):
    """PutItem of the item named ``label``: _ACCEPTED on success, else the (code, message) refusal."""
    try:
        ddb.put_item(
            TableName=table,
            Item={"ticket": {"S": label}, "lane": {"S": "intake"}},
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return _ACCEPTED


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A write the new table answers while it still reads CREATING is refused as not found and
    stores nothing; once the table is ACTIVE the identical write succeeds and a consistent read
    returns it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_CreateTable.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-early-")
    created = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "ticket", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "ticket", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    first = created["TableDescription"]["TableStatus"]
    assert first in ("CREATING", "ACTIVE"), f"CreateTable answered TableStatus={first!r}"

    # Write at once and keep writing (bounded) until one write lands. Each write is followed by
    # a DescribeTable: the status only moves CREATING -> ACTIVE, so a table that still reads
    # CREATING after a write was not ACTIVE when that write arrived, and the write must be refused.
    refused: dict[str, tuple[str, str]] = {}
    refused_while_creating: list[str] = []
    landed = None
    for attempt in range(30):
        label = f"early-{attempt:02d}"
        outcome = _put(ddb, table, label)
        after = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if after == "CREATING":
            assert outcome != _ACCEPTED, (
                f"write {label!r} was accepted although the table still reads CREATING after it"
            )
            refused_while_creating.append(label)
        if outcome == _ACCEPTED:
            assert after == "ACTIVE", f"write {label!r} was accepted with the table reading {after!r}"
            landed = label
            break
        refused[label] = outcome
        time.sleep(min(2.0, 0.25 * (attempt + 1)))
    assert landed is not None, f"no write landed in 30 attempts; refusals {refused!r}"
    wrong = {k: v for k, v in refused.items() if v != _NOT_FOUND}
    assert not wrong, f"writes before the table was usable were refused as {wrong!r}, expected {_NOT_FOUND!r}"

    _await_active(ddb, table)
    stored = ddb.scan(TableName=table, ConsistentRead=True)["Items"]
    labels = sorted(item["ticket"]["S"] for item in stored)
    assert labels == [landed], f"the table holds {labels!r}; only {landed!r} was accepted"
    for label in refused:
        gone = ddb.get_item(TableName=table, Key={"ticket": {"S": label}}, ConsistentRead=True)
        assert "Item" not in gone, f"refused write {label!r} was stored as {gone['Item']!r}"

    replay = "early-00"
    again = _put(ddb, table, replay)
    assert again == _ACCEPTED, f"the same write to the ACTIVE table was refused with {again!r}"
    read = ddb.get_item(TableName=table, Key={"ticket": {"S": replay}}, ConsistentRead=True)
    assert read.get("Item") == {"ticket": {"S": replay}, "lane": {"S": "intake"}}, (
        f"the write to the ACTIVE table read back as {read.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
