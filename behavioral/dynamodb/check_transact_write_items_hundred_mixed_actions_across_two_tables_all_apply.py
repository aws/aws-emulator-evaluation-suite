"""transact-write-items-hundred-mixed-actions-across-two-tables-all-apply."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-items-hundred-mixed-actions-across-two-tables-all-apply"
GROUP = "transactions"
SERVICES = ["dynamodb"]

PER_KIND = 25
OPENING_BALANCE = 40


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


def _make_table(ctx, ddb, prefix: str) -> str:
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


def _seed(ddb, table: str, items: list) -> None:
    """Write ``items`` in BatchWriteItem chunks of 25, resending unprocessed ones a bounded number of times."""
    for start in range(0, len(items), 25):
        pending = {table: [{"PutRequest": {"Item": it}} for it in items[start:start + 25]]}
        for attempt in range(6):
            pending = ddb.batch_write_item(RequestItems=pending).get("UnprocessedItems") or {}
            if not pending:
                break
            time.sleep(min(2.0, 0.25 * 2 ** attempt))
        assert not pending, f"seeding left unprocessed writes after 6 attempts: {pending!r}"


def _stored(ddb, table: str) -> dict:
    """Every item in ``table`` by partition key, read strongly consistent across all pages."""
    found = {}
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        for item in page["Items"]:
            found[item["pk"]["S"]] = item
    return found


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """One transaction of exactly 100 actions, 25 each of Put, Update, Delete and ConditionCheck over two
    tables, applies every write: credits land, deletes remove, Puts appear, checked items stay as they were.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html
    """
    ddb = ctx.client("dynamodb")
    ledger = _make_table(ctx, ddb, "sim2real-behav-ledger-")
    journal = _make_table(ctx, ddb, "sim2real-behav-journal-")
    waiter = ddb.get_waiter("table_exists")
    for name in (ledger, journal):
        waiter.wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    credited = [f"credit-{n:02d}" for n in range(PER_KIND)]
    closed = [f"close-{n:02d}" for n in range(PER_KIND)]
    audited = [f"audit-{n:02d}" for n in range(PER_KIND)]
    seed = (
        [{"pk": {"S": k}, "balance": {"N": str(OPENING_BALANCE)}} for k in credited]
        + [{"pk": {"S": k}, "balance": {"N": "0"}} for k in closed]
        + [{"pk": {"S": k}, "state": {"S": "frozen"}} for k in audited]
    )
    _seed(ddb, ledger, seed)

    actions = []
    for n in range(PER_KIND):
        actions.append({"Update": {
            "TableName": ledger,
            "Key": {"pk": {"S": credited[n]}},
            "UpdateExpression": "SET balance = balance + :amount",
            "ConditionExpression": "attribute_exists(pk)",
            "ExpressionAttributeValues": {":amount": {"N": str(n + 1)}},
        }})
        actions.append({"Delete": {
            "TableName": ledger,
            "Key": {"pk": {"S": closed[n]}},
            "ConditionExpression": "balance = :zero",
            "ExpressionAttributeValues": {":zero": {"N": "0"}},
        }})
        actions.append({"ConditionCheck": {
            "TableName": ledger,
            "Key": {"pk": {"S": audited[n]}},
            "ConditionExpression": "#st = :frozen",
            "ExpressionAttributeNames": {"#st": "state"},
            "ExpressionAttributeValues": {":frozen": {"S": "frozen"}},
        }})
        actions.append({"Put": {
            "TableName": journal,
            "Item": {"pk": {"S": f"entry-{n:02d}"}, "closes": {"S": closed[n]}},
            "ConditionExpression": "attribute_not_exists(pk)",
        }})
    assert len(actions) == 100, f"the transaction must carry exactly 100 actions, built {len(actions)}"

    ddb.transact_write_items(TransactItems=actions)

    ledger_items = _stored(ddb, ledger)
    assert sorted(ledger_items) == sorted(credited + audited), (
        f"after the commit the ledger must hold the 25 credited and 25 audited items and none of the "
        f"25 deleted ones; it holds {len(ledger_items)}: "
        f"{sorted(set(ledger_items) - set(credited) - set(audited))[:5]!r} unexpected"
    )
    balances = {k: ledger_items[k]["balance"]["N"] for k in credited}
    want_balances = {k: str(OPENING_BALANCE + n + 1) for n, k in enumerate(credited)}
    assert balances == want_balances, f"credited balances {balances!r}, expected {want_balances!r}"
    changed = [k for k in audited if ledger_items[k] != {"pk": {"S": k}, "state": {"S": "frozen"}}]
    assert changed == [], f"ConditionCheck targets must be left as seeded, changed: {changed!r}"

    journal_items = _stored(ddb, journal)
    want_journal = {f"entry-{n:02d}": closed[n] for n in range(PER_KIND)}
    got_journal = {k: v.get("closes", {}).get("S") for k, v in journal_items.items()}
    assert got_journal == want_journal, f"the second table holds {got_journal!r}, expected {want_journal!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
