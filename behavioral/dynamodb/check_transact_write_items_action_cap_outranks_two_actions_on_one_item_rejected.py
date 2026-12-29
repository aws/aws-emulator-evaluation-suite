"""transact-write-items-action-cap-outranks-two-actions-on-one-item-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-items-action-cap-outranks-two-actions-on-one-item-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]

ACTION_CAP = 100
CAP_MESSAGE = (
    "1 validation error detected: Value at 'TransactItems' failed to satisfy constraint: "
    "Member must have length less than or equal to 100"
)
SAME_ITEM_MESSAGE = "Transaction request cannot include multiple operations on one item"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """The ``(code, message)`` pair ``fn`` is refused with; a call that succeeds raises."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the transaction should have been refused, but it committed: {outcome!r}")


def _stored_ids(ddb, table: str) -> set:
    """The partition keys held in ``table``, from a strongly consistent scan of every page."""
    ids = set()
    pages = ddb.get_paginator("scan").paginate(
        TableName=table, ConsistentRead=True, ProjectionExpression="pk"
    )
    for page in pages:
        ids.update(row["pk"]["S"] for row in page["Items"])
    return ids


def _writes(table: str, label: str, count: int) -> list:
    """``count`` Put actions on distinct items labelled ``label``."""
    return [
        {"Put": {"TableName": table, "Item": {"pk": {"S": f"{label}#{i:03d}"}, "n": {"N": str(i)}}}}
        for i in range(count)
    ]


def _guard_on(table: str, item_id: str) -> dict:
    """A ConditionCheck on ``item_id``, the same item a Put in the request writes."""
    return {"ConditionCheck": {
        "TableName": table,
        "Key": {"pk": {"S": item_id}},
        "ConditionExpression": "attribute_not_exists(pk)",
    }}


@tags("axis:precedence", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Two actions on one item refuse a TransactWriteItems, but at 101 actions the 100-action cap
    ValidationException is the one reported; neither request writes anything, and the same request
    with 100 actions on distinct items commits all of them.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-txprec-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: ddb.delete_table(TableName=t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    # One break: 100 actions, but a ConditionCheck and a Put name the same item.
    within_cap = _writes(table, "dup", ACTION_CAP - 1)
    within_cap.append(_guard_on(table, "dup#000"))
    assert len(within_cap) == ACTION_CAP, f"built {len(within_cap)} actions, wanted {ACTION_CAP}"
    got = _refused(lambda: ddb.transact_write_items(TransactItems=within_cap))
    assert got == ("ValidationException", SAME_ITEM_MESSAGE), (
        f"a 100-action transaction with two actions on one item: expected "
        f"{('ValidationException', SAME_ITEM_MESSAGE)!r}, got {got!r}"
    )
    held = _stored_ids(ddb, table)
    assert held == set(), f"the refused transaction wrote {len(held)} items, e.g. {sorted(held)[:3]!r}"

    # Two breaks: the same shared item, and one action past the cap.
    over_cap = _writes(table, "dup", ACTION_CAP)
    over_cap.append(_guard_on(table, "dup#000"))
    assert len(over_cap) == ACTION_CAP + 1, f"built {len(over_cap)} actions, wanted {ACTION_CAP + 1}"
    got = _refused(lambda: ddb.transact_write_items(TransactItems=over_cap))
    assert got == ("ValidationException", CAP_MESSAGE), (
        f"101 actions with two on one item: expected the cap refusal "
        f"{('ValidationException', CAP_MESSAGE)!r}, got {got!r}"
    )
    held = _stored_ids(ddb, table)
    assert held == set(), f"the refused transaction wrote {len(held)} items, e.g. {sorted(held)[:3]!r}"

    # Both repaired: 100 actions, each on its own item.
    ddb.transact_write_items(TransactItems=_writes(table, "dup", ACTION_CAP))
    held = _stored_ids(ddb, table)
    expected = {f"dup#{i:03d}" for i in range(ACTION_CAP)}
    assert held == expected, (
        f"the repaired transaction should hold exactly {ACTION_CAP} items; {len(held)} held, "
        f"missing {sorted(expected - held)[:3]!r}, unexpected {sorted(held - expected)[:3]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
