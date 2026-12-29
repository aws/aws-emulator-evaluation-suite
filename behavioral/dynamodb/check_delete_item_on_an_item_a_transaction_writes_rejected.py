"""delete-item-on-an-item-a-transaction-writes-rejected."""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-item-on-an-item-a-transaction-writes-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]

CONFLICT = ("TransactionConflictException", "Transaction is ongoing for the item")
CONDITION_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")
TXN_CANCELLED = "TransactionCanceledException"
TICKET = {"pk": {"S": "ticket#7"}}
SIDE_WRITES = 9
TRANSACTIONS = 6
DELETERS = 4
DELETES_EACH = 2
# The contention stops at the first conflicted delete, or after this many rounds.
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


def _table_gone(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _ticket(ddb, table):
    return ddb.get_item(TableName=table, Key=TICKET, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DeleteItem on an item an in-flight TransactWriteItems writes is refused with
    TransactionConflictException and its exact message, and the item survives with every commit.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html
    """
    ddb = ctx.client("dynamodb")
    # A single attempt, so no refusal is absorbed by an SDK retry.
    plain = ctx.client("dynamodb", config=Config(retries={"mode": "standard", "max_attempts": 1},
                                                 max_pool_connections=16))
    table = ctx.unique_name("sim2real-ddb-delconflict-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _table_gone(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    ddb.put_item(TableName=table, Item={**TICKET, "stamps": {"N": "0"}})

    # The condition never holds, so a delete that meets no transaction is refused on its condition
    # and none can remove the ticket.
    guarded_delete = {
        "TableName": table,
        "Key": TICKET,
        "ConditionExpression": "stamps < :floor",
        "ExpressionAttributeValues": {":floor": {"N": "0"}},
    }

    # Positive control: uncontended, the guarded delete is refused on its condition and the
    # ticket stays.
    try:
        plain.delete_item(**guarded_delete)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError("a DeleteItem whose condition is false was accepted")
    assert got == CONDITION_FAILED, f"an uncontended false-condition delete is {CONDITION_FAILED!r}, got {got!r}"
    assert _ticket(ddb, table) is not None, "a refused delete must leave the ticket in place"

    def stamp(label):
        acts = [{"Update": {"TableName": table, "Key": TICKET, "UpdateExpression": "ADD stamps :one",
                            "ExpressionAttributeValues": {":one": {"N": "1"}}}}]
        acts += [{"Put": {"TableName": table, "Item": {"pk": {"S": f"stub#{label}#{j}"}}}}
                 for j in range(SIDE_WRITES)]
        return acts

    guard = threading.Lock()
    refusals, txn_codes = [], []
    deletes_accepted = 0
    commits = 0

    for rnd in range(ROUNDS):
        line_up = threading.Barrier(TRANSACTIONS + DELETERS)

        def stamper(n, rnd=rnd, line_up=line_up):
            nonlocal commits
            line_up.wait(timeout=30)
            try:
                plain.transact_write_items(TransactItems=stamp(f"{rnd}.{n}"))
            except ClientError as exc:
                with guard:
                    txn_codes.append(exc.response.get("Error", {}).get("Code"))
                return
            with guard:
                commits += 1

        def deleter(_, line_up=line_up):
            nonlocal deletes_accepted
            line_up.wait(timeout=30)
            for _try in range(DELETES_EACH):
                try:
                    plain.delete_item(**guarded_delete)
                except ClientError as exc:
                    err = exc.response.get("Error", {})
                    with guard:
                        refusals.append((err.get("Code"), err.get("Message")))
                    continue
                with guard:
                    deletes_accepted += 1

        with ThreadPoolExecutor(max_workers=TRANSACTIONS + DELETERS) as pool:
            work = [pool.submit(stamper, n) for n in range(TRANSACTIONS)]
            work += [pool.submit(deleter, n) for n in range(DELETERS)]
            for item in work:
                item.result()
        if CONFLICT in refusals:
            break

    assert deletes_accepted == 0, f"a delete whose condition is false was accepted {deletes_accepted!r} times"
    conflicted = [r for r in refusals if r == CONFLICT]
    assert conflicted, (
        f"no DeleteItem met an ongoing transaction across {ROUNDS!r} rounds of {TRANSACTIONS!r} "
        f"transactions on the same item; expected {CONFLICT!r}")
    unexplained = sorted({r for r in refusals if r != CONFLICT and r != CONDITION_FAILED})
    assert not unexplained, (
        f"a delete is refused as {CONFLICT!r} while a transaction holds the item and as "
        f"{CONDITION_FAILED!r} otherwise; got {unexplained!r}")
    odd_txn = sorted({c for c in txn_codes if c != TXN_CANCELLED})
    assert not odd_txn, f"a transaction that loses is cancelled as {TXN_CANCELLED!r}; got {odd_txn!r}"

    ticket = _ticket(ddb, table)
    assert ticket is not None, "the ticket must survive every refused delete"
    assert ticket["stamps"]["N"] == str(commits), (
        f"the ticket carries one stamp per committed transaction ({commits!r}), got {ticket['stamps']['N']!r}")

    # Restore: an uncontended delete whose condition holds removes the ticket.
    plain.delete_item(TableName=table, Key=TICKET, ConditionExpression="attribute_exists(pk)")
    assert _ticket(ddb, table) is None, "an accepted DeleteItem leaves no ticket for a consistent read"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
