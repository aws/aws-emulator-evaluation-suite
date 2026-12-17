"""transact-write-items-action-cap-outranks-a-missing-table."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-items-action-cap-outranks-a-missing-table"
GROUP = "transactions"
SERVICES = ["dynamodb"]

CAP = 100
OVER_CAP_MESSAGE = (
    "1 validation error detected: Value at 'TransactItems' failed to satisfy constraint: "
    "Member must have length less than or equal to 100"
)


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


def _keys(ddb, table: str) -> set:
    """Every partition key stored in ``table``, read strongly consistent over all pages."""
    found = set()
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        found.update(item["pk"]["S"] for item in page["Items"])
    return found


def _puts(table: str, prefix: str, count: int) -> list:
    return [{"Put": {"TableName": table, "Item": {"pk": {"S": f"{prefix}-{n:03d}"}}}} for n in range(count)]


@tags("axis:precedence", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems naming a table that does not exist is refused ResourceNotFoundException,
    but with 101 actions the 100-action cap ValidationException wins; neither writes, and the
    same request at 100 actions on existing tables commits every item.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-txcap-")
    absent = ctx.unique_name("sim2real-behav-txnone-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    stray = {"Put": {"TableName": absent, "Item": {"pk": {"S": "stray-000"}}}}

    # One break: exactly at the cap, one action names a table that was never created.
    at_cap = _puts(table, "solo", CAP - 1) + [stray]
    got = _refusal(lambda: ddb.transact_write_items(TransactItems=at_cap))
    assert got == ("ResourceNotFoundException", "Requested resource not found"), (
        f"a 100-action transaction naming a missing table must be refused as not found, got {got!r}"
    )
    stored = _keys(ddb, table)
    assert stored == set(), f"a refused transaction must write nothing, the table holds {sorted(stored)[:5]!r}"

    # Two breaks: the same missing table, and one action over the cap.
    over_cap = _puts(table, "pair", CAP) + [stray]
    got = _refusal(lambda: ddb.transact_write_items(TransactItems=over_cap))
    assert got == ("ValidationException", OVER_CAP_MESSAGE), (
        f"a 101-action transaction naming a missing table must fail the action cap first, got {got!r}"
    )
    stored = _keys(ddb, table)
    assert stored == set(), f"a refused transaction must write nothing, the table holds {sorted(stored)[:5]!r}"

    # Both repaired: 100 actions, every one on the existing table.
    repaired = _puts(table, "pair", CAP)
    ddb.transact_write_items(TransactItems=repaired)
    stored = _keys(ddb, table)
    want = {f"pair-{n:03d}" for n in range(CAP)}
    assert stored == want, (
        f"the repaired 100-action transaction must write exactly its 100 items; "
        f"{len(stored)} stored, missing {sorted(want - stored)[:5]!r}, extra {sorted(stored - want)[:5]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
