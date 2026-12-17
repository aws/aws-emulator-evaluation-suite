"""update-item-list-append-of-two-values-replaces-stored-string."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-list-append-of-two-values-replaces-stored-string"
GROUP = "update-expression"
SERVICES = ["dynamodb"]


def _allowance(ctx) -> float:
    """Seconds one table wait may take, bounded by what the runner still leaves the check."""
    left = ctx.time_left()
    if left is None:
        return 240.0
    return max(30.0, min(240.0, left - 45.0))


def _await_active(ctx, ddb, table: str) -> None:
    """Read the table status until ACTIVE; raise if the allowance is used up first."""
    end = time.monotonic() + _allowance(ctx)
    while True:
        state = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if state == "ACTIVE":
            return
        if time.monotonic() > end:
            raise AssertionError(f"table {table!r} stayed {state!r}")
        time.sleep(1.0)


def _delete_and_confirm(ctx, ddb, table: str) -> None:
    """Delete the table and read until it is gone; only its not-found code counts as gone."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    end = time.monotonic() + _allowance(ctx)
    while True:
        try:
            ddb.describe_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"table {table!r} outlived its delete wait")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """list_append over two value operands builds their concatenation in operand order, replacing a
    stored String and creating an absent attribute, with no document path in either operand.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-twovals-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_and_confirm(ctx, ddb, table))
    _await_active(ctx, ddb, table)

    key = {"pk": {"S": "ticket-3"}}
    ddb.put_item(TableName=table, Item={**key, "label": {"S": "draft"}, "hits": {"N": "4"}})

    head = {"L": [{"S": "red"}, {"N": "12"}]}
    tail = {"L": [{"BOOL": False}]}
    answer = ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET label = list_append(:head, :tail), extra = list_append(:tail, :head)",
        ExpressionAttributeValues={":head": head, ":tail": tail},
        ReturnValues="UPDATED_OLD",
    )
    assert answer["Attributes"] == {"label": {"S": "draft"}}, (
        f"UPDATED_OLD should hold only the String label replaced; it was {answer['Attributes']!r}"
    )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    want_label = {"L": [{"S": "red"}, {"N": "12"}, {"BOOL": False}]}
    want_extra = {"L": [{"BOOL": False}, {"S": "red"}, {"N": "12"}]}
    assert item["label"] == want_label, f"label became {item['label']!r}, not {want_label!r}"
    assert item["extra"] == want_extra, f"extra became {item['extra']!r}, not {want_extra!r}"
    assert item == {**key, "hits": {"N": "4"}, "label": want_label, "extra": want_extra}, (
        f"the update touched an attribute it did not name; the item reads {item!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
