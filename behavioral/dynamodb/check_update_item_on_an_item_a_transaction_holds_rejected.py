"""update-item-on-an-item-a-transaction-holds-rejected."""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-on-an-item-a-transaction-holds-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]

CONFLICT = "TransactionConflictException"
CONFLICT_TEXT = "Transaction is ongoing for the item"
CANCELLED = "TransactionCanceledException"
LEDGER_KEY = {"pk": {"S": "ledger"}}
# Each transaction also writes this many items of its own, which widens the window it holds the ledger.
COMPANIONS = 9
TRANSACTIONS_PER_ROUND = 6
WRITERS_PER_ROUND = 4
CALLS_PER_WRITER = 2
# The race stops at the first refused UpdateItem, or after this many rounds.
ROUNDS = 3


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _ledger_total(ddb, table):
    item = ddb.get_item(TableName=table, Key=LEDGER_KEY, ConsistentRead=True)["Item"]
    return int(item["total"]["N"])


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UpdateItem on an item an in-flight TransactWriteItems holds is refused with
    TransactionConflictException and its exact message, adds nothing, and succeeds once uncontended.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html
    """
    ddb = ctx.client("dynamodb")
    # No SDK retry, so every refusal AWS sends reaches the check.
    once = ctx.client("dynamodb", config=Config(retries={"mode": "standard", "max_attempts": 1},
                                                max_pool_connections=16))
    table = ctx.unique_name("sim2real-ddb-holdconflict-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    ddb.put_item(TableName=table, Item={**LEDGER_KEY, "total": {"N": "0"}})

    add_one = {
        "TableName": table,
        "Key": LEDGER_KEY,
        "UpdateExpression": "ADD #t :inc",
        "ExpressionAttributeNames": {"#t": "total"},
        "ExpressionAttributeValues": {":inc": {"N": "1"}},
    }

    # Positive control: an uncontended UpdateItem is accepted and lands.
    once.update_item(**add_one)
    total = _ledger_total(ddb, table)
    assert total == 1, f"an uncontended UpdateItem adds 1 to the ledger, total is {total!r}"

    def transaction(label):
        actions = [{"Update": dict(add_one)}]
        actions += [{"Put": {"TableName": table, "Item": {"pk": {"S": f"entry#{label}#{n}"}}}}
                    for n in range(COMPANIONS)]
        return actions

    writer_refusals, txn_refusals = [], []
    updates_accepted = txns_committed = 0
    counts_lock = threading.Lock()

    for rnd in range(ROUNDS):
        start = threading.Barrier(TRANSACTIONS_PER_ROUND + WRITERS_PER_ROUND)

        def transact(i, rnd=rnd, start=start):
            nonlocal txns_committed
            start.wait(timeout=30)
            try:
                once.transact_write_items(TransactItems=transaction(f"r{rnd}t{i}"))
            except ClientError as exc:
                err = exc.response.get("Error", {})
                with counts_lock:
                    txn_refusals.append(err.get("Code"))
                return
            with counts_lock:
                txns_committed += 1

        def write(_, start=start):
            nonlocal updates_accepted
            start.wait(timeout=30)
            for _call in range(CALLS_PER_WRITER):
                try:
                    once.update_item(**add_one)
                except ClientError as exc:
                    err = exc.response.get("Error", {})
                    with counts_lock:
                        writer_refusals.append((err.get("Code"), err.get("Message")))
                    continue
                with counts_lock:
                    updates_accepted += 1

        with ThreadPoolExecutor(max_workers=TRANSACTIONS_PER_ROUND + WRITERS_PER_ROUND) as pool:
            jobs = [pool.submit(transact, i) for i in range(TRANSACTIONS_PER_ROUND)]
            jobs += [pool.submit(write, i) for i in range(WRITERS_PER_ROUND)]
            for job in jobs:
                job.result()
        if writer_refusals:
            break

    assert writer_refusals, (
        f"no UpdateItem was refused while {ROUNDS * TRANSACTIONS_PER_ROUND!r} transactions wrote "
        f"the same item; expected at least one {CONFLICT!r}")
    odd = sorted({r for r in writer_refusals if r != (CONFLICT, CONFLICT_TEXT)})
    assert not odd, (
        f"an UpdateItem that meets an ongoing transaction is refused as "
        f"{(CONFLICT, CONFLICT_TEXT)!r} only; got {odd!r}")
    odd_txn = sorted({c for c in txn_refusals if c != CANCELLED})
    assert not odd_txn, f"a transaction that loses on the ledger is cancelled as {CANCELLED!r}; got {odd_txn!r}"

    total = _ledger_total(ddb, table)
    expected = 1 + updates_accepted + txns_committed
    assert total == expected, (
        f"the ledger holds the control, every accepted UpdateItem and every committed transaction "
        f"({expected!r}); got {total!r} with {len(writer_refusals)!r} refused UpdateItems")

    # Restore: with nothing contending, the identical UpdateItem is accepted again.
    once.update_item(**add_one)
    after = _ledger_total(ddb, table)
    assert after == expected + 1, f"the uncontended UpdateItem adds 1: expected {expected + 1!r}, got {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
