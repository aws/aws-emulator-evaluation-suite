"""partiql-insert-over-one-wcu-throttled-until-on-demand-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-insert-over-one-wcu-throttled-until-on-demand-rejected"
GROUP = "throughput-enforcement"
SERVICES = ["dynamodb"]

# About 342 write units per item: far past what one write unit a second and its banked burst cover.
_BODY_CHARS = 350_000
# The burst stops at the first refusal; this only caps it if none ever comes.
_MAX_HEAVY_WRITES = 12


def _insert(ddb, table: str, pk: str, body: str):
    return ddb.execute_statement(
        Statement=f"INSERT INTO \"{table}\" VALUE {{'pk': ?, 'body': ?}}",
        Parameters=[{"S": pk}, {"S": body}],
    )


def _wait_table(ddb, table: str, billing: str, budget_s: float) -> dict:
    """Poll DescribeTable until the table is ACTIVE under the ``billing`` mode."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = ddb.describe_table(TableName=table)["Table"]
        mode = seen.get("BillingModeSummary", {}).get("BillingMode", "PROVISIONED")
        if seen["TableStatus"] == "ACTIVE" and mode == billing:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"table never reached ACTIVE/{billing} in {budget_s:.0f}s; last status "
                f"{seen['TableStatus']!r}, billing {mode!r}"
            )
        time.sleep(2)


def _drop_table(ddb, table: str, budget_s: float) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ddb.describe_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"table still present {budget_s:.0f}s after DeleteTable")
        time.sleep(2)


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 30.0))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PartiQL INSERT past a 1-WCU table's capacity is refused with ProvisionedThroughputExceeded,
    naming the table's write limit and storing nothing; once the table is on demand it succeeds.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ExecuteStatement.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/bp-switching-capacity-modes.html
    """
    ddb = ctx.client("dynamodb")
    # No SDK retries on the writes, so the first refusal reaches the check as it was sent.
    writer = ctx.client("dynamodb", config=Config(retries={"total_max_attempts": 1}))
    table = ctx.unique_name("sim2real-pq-thr-")

    created = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t, _budget(ctx, 120.0)))
    table_arn = created["TableDescription"]["TableArn"]
    _wait_table(ddb, table, "PROVISIONED", _budget(ctx, 180.0))

    # Positive control: a small INSERT on the same table is accepted and readable.
    _insert(writer, table, "small", "s")
    small = ddb.get_item(TableName=table, Key={"pk": {"S": "small"}}, ConsistentRead=True)
    assert small.get("Item", {}).get("body") == {"S": "s"}, (
        f"the small control INSERT was not readable back: {small.get('Item')!r}"
    )

    body = "b" * _BODY_CHARS
    accepted: list[str] = []
    refusal = None
    for i in range(_MAX_HEAVY_WRITES):
        pk = f"heavy-{i}"
        try:
            _insert(writer, table, pk, body)
        except ClientError as exc:
            refusal = (pk, exc.response)
            break
        accepted.append(pk)
    assert refusal is not None, (
        f"{_MAX_HEAVY_WRITES} back-to-back ~{_BODY_CHARS // 1024} KB INSERTs on a 1-WCU table "
        f"were all accepted; provisioned write capacity is not enforced"
    )
    refused_pk, response = refusal
    err = response["Error"]
    got = (err.get("Code"), err.get("Message"))
    assert got == (
        "ProvisionedThroughputExceededException",
        "The level of configured provisioned throughput for the table was exceeded. "
        "Consider increasing your provisioning level with the UpdateTable API.",
    ), f"the over-capacity INSERT was refused with {got!r}"
    assert response.get("ResponseMetadata", {}).get("HTTPStatusCode") == 400, (
        f"the throttle answered HTTP {response.get('ResponseMetadata', {}).get('HTTPStatusCode')!r}"
    )
    reasons = response.get("ThrottlingReasons")
    assert reasons == [
        {"reason": "TableWriteProvisionedThroughputExceeded", "resource": table_arn}
    ], (
        f"ThrottlingReasons were {reasons!r}; expected one TableWriteProvisionedThroughputExceeded "
        f"entry naming the table's own ARN"
    )

    # The refused item was not stored.
    absent = ddb.get_item(
        TableName=table, Key={"pk": {"S": refused_pk}}, ConsistentRead=True,
        ProjectionExpression="pk",
    )
    assert "Item" not in absent, f"the throttled INSERT's item exists: {absent.get('Item')!r}"

    # Restore: on demand, the identical statement is accepted and its item reads back whole.
    ddb.update_table(TableName=table, BillingMode="PAY_PER_REQUEST")
    _wait_table(ddb, table, "PAY_PER_REQUEST", _budget(ctx, 600.0))
    _insert(writer, table, refused_pk, body)
    stored = ddb.get_item(TableName=table, Key={"pk": {"S": refused_pk}}, ConsistentRead=True)
    stored_body = stored.get("Item", {}).get("body", {}).get("S")
    assert stored_body == body, (
        f"after the switch to on demand the retried INSERT stored a body of "
        f"{None if stored_body is None else len(stored_body)!r} chars, expected {len(body)}"
    )

    # Every INSERT accepted before the refusal holds its item; nothing else was written.
    keys = set()
    for page in ddb.get_paginator("scan").paginate(
        TableName=table, ProjectionExpression="pk", ConsistentRead=True
    ):
        keys |= {item["pk"]["S"] for item in page["Items"]}
    assert keys == {"small", refused_pk, *accepted}, (
        f"the table holds keys {sorted(keys)!r}, expected the control, the {len(accepted)} accepted "
        f"heavy INSERTs and the retried one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
