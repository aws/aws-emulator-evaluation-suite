"""update-item-upsert-refused-until-new-table-is-active-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-upsert-refused-until-new-table-is-active-rejected"
GROUP = "table-lifecycle"
SERVICES = ["dynamodb"]

_REFUSED_BEFORE_ACTIVE = ("ResourceNotFoundException", "Requested resource not found")
#: At most this many upserts are sent before the table is known to be ACTIVE.
_TRIES_WHILE_NEW = 20
#: An on-demand table with a composite key and no indexes is ACTIVE well inside this bound.
_READY_WITHIN_S = 240.0


def _remaining(ctx, cap_s: float) -> float:
    """The smaller of cap_s and the runner's time left less 5 s, so the wait fails on its own."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _bump(ddb, table: str, sort: str, **extra):
    """An UpdateItem that adds 1 to ``hits`` on (pk=counter, sk=sort), creating the item if absent."""
    return ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "counter"}, "sk": {"S": sort}},
        UpdateExpression="ADD hits :one",
        ExpressionAttributeValues={":one": {"N": "1"}},
        **extra,
    )


def _drop_table(ddb, table: str) -> None:
    """DeleteTable, retried while the table is still being created, then a wait until it is gone."""
    for attempt in range(10):
        try:
            ddb.delete_table(TableName=table)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
            time.sleep(min(8.0, 1.0 * 2 ** attempt))
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An upsert to a newly created table may be refused only as ResourceNotFoundException, and a
    refused upsert creates no item; on the ACTIVE table the same upsert creates the item with the
    added value, and the partition holds exactly the accepted upserts, each counted once.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_CreateTable.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_UpdateItem.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-upsnew-")
    answer = ddb.create_table(
        TableName=table,
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "S"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    started = answer["TableDescription"]["TableStatus"]
    assert started in ("CREATING", "ACTIVE"), (
        f"CreateTable reported {started!r}; the model allows CREATING or ACTIVE here"
    )

    turned_away: list[str] = []
    taken: list[str] = []
    for n in range(_TRIES_WHILE_NEW):
        sort = f"while-new-{n:02d}"
        try:
            _bump(ddb, table, sort)
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            assert seen == _REFUSED_BEFORE_ACTIVE, (
                f"the upsert {sort!r} to the new table was turned away with {seen!r}, "
                f"expected {_REFUSED_BEFORE_ACTIVE!r}"
            )
            turned_away.append(sort)
            time.sleep(1)  # the new table does not take upserts yet; try the next sort key
            continue
        taken.append(sort)
        break

    until = time.monotonic() + _remaining(ctx, _READY_WITHIN_S)
    while (state := ddb.describe_table(TableName=table)["Table"]["TableStatus"]) != "ACTIVE":
        assert time.monotonic() < until, f"DescribeTable still reports {state!r}, never ACTIVE"
        time.sleep(2)

    made = _bump(ddb, table, "once-active", ReturnValues="ALL_NEW")["Attributes"]
    taken.append("once-active")
    assert made.get("hits") == {"N": "1"}, (
        f"the upsert on the ACTIVE table returned {made!r}; hits should start at 1"
    )

    rows: dict[str, dict] = {}
    for page in ddb.get_paginator("query").paginate(
        TableName=table, ConsistentRead=True, KeyConditionExpression="pk = :p",
        ExpressionAttributeValues={":p": {"S": "counter"}},
    ):
        rows.update({item["sk"]["S"]: item for item in page["Items"]})
    assert sorted(rows) == sorted(taken), (
        f"the partition holds sort keys {sorted(rows)!r}, expected exactly the accepted upserts "
        f"{sorted(taken)!r} and none of those turned away {sorted(turned_away)!r}"
    )
    counts = {sort: item.get("hits") for sort, item in rows.items()}
    assert all(v == {"N": "1"} for v in counts.values()), (
        f"each accepted upsert adds 1 exactly once, but hits read {counts!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
