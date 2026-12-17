"""put-item-racing-write-transaction-any-refusal-is-transaction-conflict."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-item-racing-write-transaction-any-refusal-is-transaction-conflict"
GROUP = "transactions"
SERVICES = ["dynamodb"]

_CONFLICT = ("TransactionConflictException", "Transaction is ongoing for the item")
_LANES = 7
_BATCH_PAD = 93
_MAX_ROUNDS = 6


def _drop_table(ddb, name):
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _key(round_no, lane):
    return {"pk": {"S": f"lane-{round_no}-{lane}"}}


def _transaction(ddb, table, round_no):
    """One write transaction over every lane item of the round plus pad items it creates."""
    actions = [{"Update": {
        "TableName": table, "Key": _key(round_no, lane),
        "UpdateExpression": "SET txn_round = :r",
        "ExpressionAttributeValues": {":r": {"N": str(round_no)}},
    }} for lane in range(_LANES)]
    actions += [{"Put": {"TableName": table, "Item": {
        "pk": {"S": f"pad-{round_no}-{i}"}, "txn_round": {"N": str(round_no)}}}}
        for i in range(_BATCH_PAD)]
    try:
        ddb.transact_write_items(TransactItems=actions)
    except ClientError as exc:
        return exc
    return None


def _put(ddb, table, round_no, lane):
    """A plain PutItem replacing the lane item; returns the ClientError or None."""
    item = dict(_key(round_no, lane), writer={"S": f"put-{round_no}-{lane}"})
    try:
        ddb.put_item(TableName=table, Item=item)
    except ClientError as exc:
        return exc
    return None


def _pad_count(ddb, table, round_no):
    """How many of the round's pad items a consistent BatchGetItem finds."""
    pending = {table: {"Keys": [{"pk": {"S": f"pad-{round_no}-{i}"}} for i in range(_BATCH_PAD)],
                       "ConsistentRead": True, "ProjectionExpression": "pk"}}
    found = 0
    for _ in range(10):
        out = ddb.batch_get_item(RequestItems=pending)
        found += len(out["Responses"].get(table, []))
        pending = out.get("UnprocessedKeys") or {}
        if not pending:
            return found
    raise AssertionError(f"BatchGetItem left keys unprocessed after 10 calls: {pending!r}")


def _race(ddb, table, round_no):
    gate = threading.Barrier(_LANES + 1)

    def start_txn():
        gate.wait(timeout=30)
        return _transaction(ddb, table, round_no)

    def start_put(lane):
        gate.wait(timeout=30)
        # fixed-wait: spreads the puts across the transaction's commit window
        time.sleep(0.02 * (lane + 1))
        return _put(ddb, table, round_no, lane)

    with ThreadPoolExecutor(max_workers=_LANES + 1) as pool:
        txn = pool.submit(start_txn)
        puts = [pool.submit(start_put, lane) for lane in range(_LANES)]
        return txn.result(), [p.result() for p in puts]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutItems racing a TransactWriteItems on the same items end in a serialized order: any put
    refused is refused with TransactionConflictException and leaves the item as it was, an accepted
    one replaces it, and the transaction's writes land all together or not at all.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html
    """
    ddb = ctx.client("dynamodb", config=Config(retries={"mode": "standard", "max_attempts": 1}))
    table = ctx.unique_name("sim2real-txput-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    refused_total = 0
    for round_no in range(_MAX_ROUNDS):
        ddb.batch_write_item(RequestItems={table: [
            {"PutRequest": {"Item": dict(_key(round_no, lane), origin={"S": "seed"})}}
            for lane in range(_LANES)]})
        txn_error, put_errors = _race(ddb, table, round_no)

        if txn_error is not None:
            reasons = [r.get("Code", "None") for r in
                       txn_error.response.get("CancellationReasons", [])]
            assert txn_error.response["Error"]["Code"] == "TransactionCanceledException", (
                f"the transaction failed with {txn_error.response['Error']!r}")
            assert len(reasons) == _LANES + _BATCH_PAD, (
                f"the cancellation listed {len(reasons)} reasons for {_LANES + _BATCH_PAD} actions")
            assert {c for c in reasons if c != "None"} == {"TransactionConflict"}, (
                f"the cancellation reasons were {sorted(set(reasons))!r}")

        pads = _pad_count(ddb, table, round_no)
        expected_pads = 0 if txn_error is not None else _BATCH_PAD
        assert pads == expected_pads, (
            f"{pads} of {_BATCH_PAD} pad items exist after a transaction that "
            f"{'was cancelled' if txn_error is not None else 'committed'}")

        for lane, err in enumerate(put_errors):
            got = ddb.get_item(TableName=table, Key=_key(round_no, lane),
                               ConsistentRead=True).get("Item")
            assert got is not None, f"lane {lane} of round {round_no} has no item at all"
            if err is None:
                assert got.get("writer") == {"S": f"put-{round_no}-{lane}"}, (
                    f"an accepted put did not replace lane {lane}: item is {got!r}")
                assert "origin" not in got, f"an accepted put kept the seed attribute: {got!r}"
                continue
            refused_total += 1
            error = err.response["Error"]
            assert (error["Code"], error["Message"]) == _CONFLICT, (
                f"a put on a transaction-held item was refused with {error!r}, expected {_CONFLICT!r}")
            assert got.get("origin") == {"S": "seed"}, (
                f"a refused put changed lane {lane}: item is {got!r}")
            assert "writer" not in got, f"a refused put's value landed on lane {lane}: {got!r}"
            if txn_error is None:
                assert got.get("txn_round") == {"N": str(round_no)}, (
                    f"the committed transaction's update is missing on lane {lane}: {got!r}")
        if refused_total:
            break
    assert refused_total, (
        f"no put was refused in {_MAX_ROUNDS} rounds, so the race with the transaction "
        f"was never observed")

    # With no transaction in flight, the identical put on the same lane item succeeds.
    assert _put(ddb, table, 0, 0) is None, "a put with no transaction in flight was refused"
    after = ddb.get_item(TableName=table, Key=_key(0, 0), ConsistentRead=True)["Item"]
    assert set(after) == {"pk", "writer"} and after["writer"] == {"S": "put-0-0"}, (
        f"the uncontended put did not replace the item: {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
