"""get-item-with-only-the-partition-key-of-a-composite-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-item-with-only-the-partition-key-of-a-composite-key-rejected"
GROUP = "primary-key-addressing"
SERVICES = ["dynamodb"]


def _refused(fn) -> tuple[str, str]:
    """The (code, message) pair ``fn`` is refused with; an accepted call fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused; it answered {reply!r}")


def _remove_table(ddb, name: str) -> None:
    """Delete table ``name``, then wait for it to be gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _until_active(ddb, name: str, budget_s: float = 240.0) -> None:
    """Read DescribeTable until the table reports ACTIVE."""
    stop = time.monotonic() + budget_s
    status = None
    while True:
        try:
            status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if status == "ACTIVE":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"table status was {status!r} after {budget_s}s, never ACTIVE")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetItem on a partition-plus-sort-key table must name both key attributes: the partition
    key alone is refused even though a Query on that partition finds the stored item.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_GetItem.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-getkey-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "order_id", "AttributeType": "S"},
            {"AttributeName": "line", "AttributeType": "N"},
        ],
        KeySchema=[
            {"AttributeName": "order_id", "KeyType": "HASH"},
            {"AttributeName": "line", "KeyType": "RANGE"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _remove_table(ddb, name))
    _until_active(ddb, table)

    stored = {"order_id": {"S": "ord-41"}, "line": {"N": "3"}, "sku": {"S": "lamp"}}
    ddb.put_item(TableName=table, Item=stored)

    full_key = {"order_id": {"S": "ord-41"}, "line": {"N": "3"}}
    found = ddb.get_item(TableName=table, Key=full_key, ConsistentRead=True).get("Item")
    assert found == stored, f"GetItem with the full key returned {found!r}, expected {stored!r}"

    partial = {"order_id": {"S": "ord-41"}}
    got = _refused(lambda: ddb.get_item(TableName=table, Key=partial, ConsistentRead=True))
    assert got == ("ValidationException", "The provided key element does not match the schema"), (
        f"GetItem with only the partition key returned {got!r}"
    )

    # The partition value itself is valid: a Query on it returns exactly the stored item.
    q = ddb.query(
        TableName=table,
        KeyConditionExpression="order_id = :o",
        ExpressionAttributeValues={":o": {"S": "ord-41"}},
        ConsistentRead=True,
    )
    assert q["Items"] == [stored], f"Query on the partition returned {q['Items']!r}"

    again = ddb.get_item(TableName=table, Key=full_key, ConsistentRead=True).get("Item")
    assert again == stored, f"the full-key GetItem after the refusal returned {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
