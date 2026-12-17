"""execute-statement-select-past-one-rcu-names-table-read-reason-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-statement-select-past-one-rcu-names-table-read-reason-rejected"
GROUP = "capacity"
SERVICES = ["dynamodb"]

# About 370 KB: a strongly consistent read of it costs about 93 read units.
_BLOB = "r" * 378_000
_READ_CAP = 15
_THROTTLE_TEXT = (
    "The level of configured provisioned throughput for the table was exceeded. "
    "Consider increasing your provisioning level with the UpdateTable API."
)


def _left(ctx, want: float) -> float:
    remaining = ctx.time_left()
    return want if remaining is None else max(10.0, min(want, remaining - 30.0))


def _settle(ddb, table: str, mode: str, budget_s: float) -> None:
    """Poll until the table is ACTIVE in billing mode ``mode``."""
    stop = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_table(TableName=table)["Table"]
        billing = desc.get("BillingModeSummary", {}).get("BillingMode", "PROVISIONED")
        if desc["TableStatus"] == "ACTIVE" and billing == mode:
            return
        if time.monotonic() > stop:
            raise AssertionError(
                f"table was {desc['TableStatus']!r} in mode {billing!r} after {budget_s:.0f}s, "
                f"expected ACTIVE in {mode!r}"
            )
        time.sleep(2)


def _remove(ddb, table: str, budget_s: float) -> None:
    """DeleteTable, then poll DescribeTable until the table is gone."""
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
            raise AssertionError(f"table still present {budget_s:.0f}s after DeleteTable")
        time.sleep(2)


def _select(client, table: str, pk: str) -> list:
    return client.execute_statement(
        Statement=f'SELECT pk, cargo FROM "{table}" WHERE pk = ?',
        Parameters=[{"S": pk}],
        ConsistentRead=True,
    )["Items"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Strongly consistent PartiQL SELECTs of a large item on a 1-RCU table are refused with
    ProvisionedThroughputExceededException naming the table's read limit; on demand the same SELECT reads it.
    The on-demand re-read is the restore leg: the refused SELECT answers once the read limit is lifted.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ThrottlingReason.html
    """
    ddb = ctx.client("dynamodb")
    # The SDK does not retry these reads, so the first refusal is what the check sees.
    single = ctx.client("dynamodb", config=Config(retries={"total_max_attempts": 1}))
    table = ctx.unique_name("sim2real-esrcu-")

    made = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _remove(ddb, t, _left(ctx, 120.0)))
    arn = made["TableDescription"]["TableArn"]
    _settle(ddb, table, "PROVISIONED", _left(ctx, 180.0))

    ddb.put_item(TableName=table, Item={"pk": {"S": "tiny"}, "cargo": {"S": "t"}})
    # Legal neighbour: a SELECT of a one-unit item on the same table answers.
    tiny = _select(single, table, "tiny")
    assert tiny == [{"pk": {"S": "tiny"}, "cargo": {"S": "t"}}], f"the small SELECT returned {tiny!r}"

    ddb.put_item(TableName=table, Item={"pk": {"S": "bulky"}, "cargo": {"S": _BLOB}})

    answered = 0
    refused = None
    for _ in range(_READ_CAP):
        try:
            rows = _select(single, table, "bulky")
        except ClientError as exc:
            refused = exc.response
            break
        answered += 1
        assert rows == [{"pk": {"S": "bulky"}, "cargo": {"S": _BLOB}}], (
            f"SELECT {answered} of the large item returned {len(rows)} row(s), not the stored item"
        )
    assert refused is not None, (
        f"{_READ_CAP} strongly consistent SELECTs of a ~370 KB item all answered on a 1-RCU table"
    )
    err = refused["Error"]
    got = (err.get("Code"), err.get("Message"))
    assert got == ("ProvisionedThroughputExceededException", _THROTTLE_TEXT), (
        f"the over-capacity SELECT was refused with {got!r}"
    )
    reasons = refused.get("ThrottlingReasons")
    named = [(r.get("reason"), r.get("resource") == arn) for r in reasons or []]
    assert named == [("TableReadProvisionedThroughputExceeded", True)], (
        f"ThrottlingReasons were {named!r} as (reason, names this table); expected one "
        "TableReadProvisionedThroughputExceeded entry for the table"
    )

    ddb.update_table(TableName=table, BillingMode="PAY_PER_REQUEST")
    _settle(ddb, table, "PAY_PER_REQUEST", _left(ctx, 300.0))
    rows = _select(single, table, "bulky")
    assert rows == [{"pk": {"S": "bulky"}, "cargo": {"S": _BLOB}}], (
        f"the same SELECT on the on-demand table returned {len(rows)} row(s), not the stored item"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
