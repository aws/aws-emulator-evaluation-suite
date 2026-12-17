"""transact-condition-check-in-over-string-set-matches-by-set-equality."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-condition-check-in-over-string-set-matches-by-set-equality"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_CANCELLED = (
    "TransactionCanceledException",
    "Transaction cancelled, please refer cancellation reasons for specific reasons "
    "[ConditionalCheckFailed, None]",
)


def _guarded(undo, *not_there: str):
    """A cleanup step that tolerates only the resource's own not-found codes."""

    def step() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_there:
                raise

    return step


def _active(ctx, ddb, table: str) -> None:
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(30.0, left - 40.0))
    while ddb.describe_table(TableName=table)["Table"]["TableStatus"] != "ACTIVE":
        if time.monotonic() > deadline:
            raise AssertionError("the table was not ACTIVE before the wait ran out")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems ConditionCheck with IN over a stored String Set holds when a listed set
    equals it in any order, so the sibling Put commits; listing only a subset and a superset fails.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txin-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guarded(lambda t=table: ddb.delete_table(TableName=t), "ResourceNotFoundException"))
    _active(ctx, ddb, table)

    gate_key = {"id": {"S": "gate"}}
    gate = {**gate_key, "roles": {"SS": ["editor", "admin", "viewer"]}}
    ddb.put_item(TableName=table, Item=gate)

    def members(grant: str, first: list, second: list) -> list:
        return [
            {"ConditionCheck": {
                "TableName": table, "Key": gate_key,
                "ConditionExpression": "#r IN (:one, :two)",
                "ExpressionAttributeNames": {"#r": "roles"},
                "ExpressionAttributeValues": {":one": {"SS": first}, ":two": {"SS": second}},
                "ReturnValuesOnConditionCheckFailure": "ALL_OLD",
            }},
            {"Put": {"TableName": table, "Item": {"id": {"S": grant}, "ok": {"BOOL": True}}}},
        ]

    ddb.transact_write_items(
        TransactItems=members("grant-a", ["guest"], ["viewer", "admin", "editor"])
    )
    granted = ddb.get_item(TableName=table, Key={"id": {"S": "grant-a"}}, ConsistentRead=True)
    assert granted.get("Item") == {"id": {"S": "grant-a"}, "ok": {"BOOL": True}}, (
        f"IN listing a set equal to the stored one did not let the Put commit: {granted.get('Item')!r}"
    )

    try:
        out = ddb.transact_write_items(
            TransactItems=members("grant-b", ["admin", "editor"], ["admin", "editor", "viewer", "x"])
        )
    except ClientError as exc:
        resp = exc.response
    else:
        raise AssertionError(f"IN over a subset and a superset was treated as a match: {out!r}")
    got = (resp["Error"]["Code"], resp["Error"]["Message"])
    assert got == _CANCELLED, f"the unmatched IN answered {got!r}, expected {_CANCELLED!r}"
    reasons = resp.get("CancellationReasons") or []
    assert len(reasons) == 2 and reasons[1] == {"Code": "None"}, f"reasons were {reasons!r}"
    first = reasons[0]
    assert (first.get("Code"), first.get("Message")) == (
        "ConditionalCheckFailed", "The conditional request failed",
    ), f"the ConditionCheck reason was {first!r}"
    old_roles = set(first.get("Item", {}).get("roles", {}).get("SS", []))
    assert old_roles == {"editor", "admin", "viewer"}, f"ALL_OLD returned roles {old_roles!r}"

    refused = ddb.get_item(TableName=table, Key={"id": {"S": "grant-b"}}, ConsistentRead=True)
    assert "Item" not in refused, f"the cancelled transaction wrote its Put: {refused['Item']!r}"
    held = ddb.get_item(TableName=table, Key=gate_key, ConsistentRead=True)["Item"]
    assert set(held["roles"]["SS"]) == {"editor", "admin", "viewer"}, f"the gate item is {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
