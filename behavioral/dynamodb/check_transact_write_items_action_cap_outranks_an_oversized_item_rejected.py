"""transact-write-items-action-cap-outranks-an-oversized-item-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-items-action-cap-outranks-an-oversized-item-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]

ACTION_CAP = 100
ITEM_SIZE_LIMIT = 400 * 1024
LEGAL_BODY = 300 * 1024
CAP_MESSAGE = (
    "1 validation error detected: Value at 'TransactItems' failed to satisfy constraint: "
    "Member must have length less than or equal to 100"
)
OVERSIZE_MESSAGE = "Item size has exceeded the maximum allowed size"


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


def _small_puts(table: str, count: int) -> list:
    """``count`` Put actions of small items on distinct keys."""
    return [{"Put": {"TableName": table, "Item": {"pk": {"S": f"row#{i:03d}"}}}} for i in range(count)]


def _bulky_put(table: str, body_len: int) -> dict:
    """A Put of one item whose ``body`` string holds ``body_len`` characters."""
    return {"Put": {"TableName": table, "Item": {"pk": {"S": "bulky"}, "body": {"S": "z" * body_len}}}}


@tags("axis:precedence", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems Put over the 400 KB item limit is refused, but at 101 actions the
    100-action cap ValidationException is the one reported; neither writes, and 100 actions whose
    large item fits the limit commit every item.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ServiceQuotas.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-txsize-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: ddb.delete_table(TableName=t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    # One break: 100 actions, one of them a Put whose item is past the item size limit.
    within_cap = _small_puts(table, ACTION_CAP - 1) + [_bulky_put(table, ITEM_SIZE_LIMIT)]
    got = _refused(lambda: ddb.transact_write_items(TransactItems=within_cap))
    assert got == ("ValidationException", OVERSIZE_MESSAGE), (
        f"a 100-action transaction holding an oversized item: expected "
        f"{('ValidationException', OVERSIZE_MESSAGE)!r}, got {got!r}"
    )
    held = _stored_ids(ddb, table)
    assert held == set(), f"the refused transaction wrote {len(held)} items, e.g. {sorted(held)[:3]!r}"

    # Two breaks: the same oversized item, and one action past the cap.
    over_cap = _small_puts(table, ACTION_CAP) + [_bulky_put(table, ITEM_SIZE_LIMIT)]
    assert len(over_cap) == ACTION_CAP + 1, f"built {len(over_cap)} actions, wanted {ACTION_CAP + 1}"
    got = _refused(lambda: ddb.transact_write_items(TransactItems=over_cap))
    assert got == ("ValidationException", CAP_MESSAGE), (
        f"101 actions holding an oversized item: expected the cap refusal "
        f"{('ValidationException', CAP_MESSAGE)!r}, got {got!r}"
    )
    held = _stored_ids(ddb, table)
    assert held == set(), f"the refused transaction wrote {len(held)} items, e.g. {sorted(held)[:3]!r}"

    # Both repaired: 100 actions, the large item within the limit.
    ddb.transact_write_items(TransactItems=_small_puts(table, ACTION_CAP - 1) + [_bulky_put(table, LEGAL_BODY)])
    held = _stored_ids(ddb, table)
    expected = {f"row#{i:03d}" for i in range(ACTION_CAP - 1)} | {"bulky"}
    assert held == expected, (
        f"the repaired transaction should hold exactly {ACTION_CAP} items; {len(held)} held, "
        f"missing {sorted(expected - held)[:3]!r}, unexpected {sorted(held - expected)[:3]!r}"
    )
    bulky = ddb.get_item(TableName=table, Key={"pk": {"S": "bulky"}}, ConsistentRead=True)["Item"]
    body_len = len(bulky["body"]["S"])
    assert body_len == LEGAL_BODY, f"the large item's body reads back {body_len} characters, wrote {LEGAL_BODY}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
