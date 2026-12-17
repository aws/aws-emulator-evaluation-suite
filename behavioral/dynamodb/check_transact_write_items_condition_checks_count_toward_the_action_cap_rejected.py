"""transact-write-items-condition-checks-count-toward-the-action-cap-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-items-condition-checks-count-toward-the-action-cap-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]

CAP = 100
GUARDS = 2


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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the transaction was expected to be refused but committed: {answer!r}")


def _new_table(ctx, ddb, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    return name


def _keys(ddb, table: str) -> set:
    """Every partition key stored in ``table``, read strongly consistent over all pages."""
    found = set()
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        found.update(item["pk"]["S"] for item in page["Items"])
    return found


def _transaction(orders: str, guards: str, batch: str, writes: int) -> list:
    """``writes`` Puts into ``orders`` plus one ConditionCheck per guard item in ``guards``."""
    actions = [
        {"Put": {"TableName": orders, "Item": {"pk": {"S": f"{batch}-{n:03d}"}}}} for n in range(writes)
    ]
    actions += [
        {"ConditionCheck": {
            "TableName": guards,
            "Key": {"pk": {"S": f"guard-{g}"}},
            "ConditionExpression": "attribute_exists(pk)",
        }}
        for g in range(GUARDS)
    ]
    return actions


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ConditionChecks count toward TransactWriteItems' 100-action cap across tables: 98 Puts and 2
    checks commit, while 99 Puts and the same 2 passing checks are refused and write nothing.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html
    """
    ddb = ctx.client("dynamodb")
    orders = _new_table(ctx, ddb, "sim2real-behav-txord-")
    guards = _new_table(ctx, ddb, "sim2real-behav-txgrd-")
    waiter = ddb.get_waiter("table_exists")
    for name in (orders, guards):
        waiter.wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    for g in range(GUARDS):
        ddb.put_item(TableName=guards, Item={"pk": {"S": f"guard-{g}"}})

    at_cap = _transaction(orders, guards, "first", CAP - GUARDS)
    assert len(at_cap) == CAP, f"the control transaction must carry {CAP} actions, built {len(at_cap)}"
    ddb.transact_write_items(TransactItems=at_cap)
    committed = {f"first-{n:03d}" for n in range(CAP - GUARDS)}
    stored = _keys(ddb, orders)
    assert stored == committed, (
        f"the 100-action transaction must write its 98 Puts; {len(stored)} stored, "
        f"missing {sorted(committed - stored)[:5]!r}, extra {sorted(stored - committed)[:5]!r}"
    )

    over_cap = _transaction(orders, guards, "second", CAP - GUARDS + 1)
    assert len(over_cap) == CAP + 1, f"the refused transaction must carry 101 actions, built {len(over_cap)}"
    got = _refusal(lambda: ddb.transact_write_items(TransactItems=over_cap))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'TransactItems' failed to satisfy constraint: "
        "Member must have length less than or equal to 100",
    ), f"99 Puts plus 2 ConditionChecks must exceed the action cap, got {got!r}"

    stored = _keys(ddb, orders)
    assert stored == committed, (
        f"a refused transaction must write none of its Puts; "
        f"{sorted(stored - committed)[:5]!r} appeared beside the committed items"
    )
    guard_keys = _keys(ddb, guards)
    assert guard_keys == {f"guard-{g}" for g in range(GUARDS)}, (
        f"ConditionCheck targets must be left as written, the guard table holds {sorted(guard_keys)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
