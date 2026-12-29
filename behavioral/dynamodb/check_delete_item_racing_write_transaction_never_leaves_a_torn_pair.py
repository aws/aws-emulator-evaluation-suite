"""delete-item-racing-write-transaction-never-leaves-a-torn-pair."""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-item-racing-write-transaction-never-leaves-a-torn-pair"
GROUP = "transactions"
SERVICES = ["dynamodb"]

ROUNDS = 3
PAIRS = 50  # one transaction over 100 items, the most TransactWriteItems takes
DELETERS = 9  # each deletes a chain of a items while the transaction runs: 10 callers


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _seed(key: str) -> dict:
    return {"pk": {"S": key}, "payload": {"S": "original"}, "v": {"N": "0"}}


def _bump(table: str, keys: list[str]):
    """The transaction: set v=1 on every item, unconditionally."""
    return [
        {"Update": {"TableName": table, "Key": {"pk": {"S": k}},
                    "UpdateExpression": "SET v = :one",
                    "ExpressionAttributeValues": {":one": {"N": "1"}}}}
        for k in keys
    ]


def _read(ddb, table: str, key: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True).get("Item")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """DeleteItems racing a TransactWriteItems over the same items never leave a torn pair: the
    transaction updates every item or, cancelled for TransactionConflict, none, and each delete's
    outcome and old image match the final item under one serial order of the two.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txdel-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    # Sequential control: the delete first, then the transaction, which upserts a fresh item.
    ddb.put_item(TableName=table, Item=_seed("ctl-a"))
    ddb.put_item(TableName=table, Item=_seed("ctl-b"))
    gone = ddb.delete_item(TableName=table, Key={"pk": {"S": "ctl-a"}}, ReturnValues="ALL_OLD")
    assert gone.get("Attributes") == _seed("ctl-a"), f"delete old image was {gone.get('Attributes')!r}"
    ddb.transact_write_items(TransactItems=_bump(table, ["ctl-a", "ctl-b"]))
    fresh = {"pk": {"S": "ctl-a"}, "v": {"N": "1"}}
    got_a, got_b = _read(ddb, table, "ctl-a"), _read(ddb, table, "ctl-b")
    assert got_a == fresh, f"an update after the delete stored {got_a!r}, expected {fresh!r}"
    assert got_b == dict(_seed("ctl-b"), v={"N": "1"}), f"control item b is {got_b!r}"

    with ThreadPoolExecutor(max_workers=DELETERS + 1) as pool:
        for r in range(ROUNDS):
            _race(ddb, table, pool, r)


def _race(ddb, table: str, pool, r: int) -> None:
    """One round: the transaction starts once a delete has landed, while the other deletes still run."""
    pairs = [(f"race{r}-{i}-a", f"race{r}-{i}-b") for i in range(PAIRS)]
    keys = [k for pair in pairs for k in pair]
    for k in keys:
        ddb.put_item(TableName=table, Item=_seed(k))
    outcome: dict = {}
    gate = threading.Barrier(DELETERS)
    landed = threading.Event()

    def transact() -> None:
        landed.wait(timeout=30)
        try:
            ddb.transact_write_items(TransactItems=_bump(table, keys))
            outcome["tx"] = None
        except ClientError as exc:
            reasons = [x.get("Code") for x in exc.response.get("CancellationReasons", [])]
            outcome["tx"] = (exc.response["Error"]["Code"], reasons)

    def delete(chain: list[str]) -> None:
        gate.wait()
        for key in chain:
            try:
                old = ddb.delete_item(TableName=table, Key={"pk": {"S": key}},
                                      ReturnValues="ALL_OLD")
                outcome[key] = ("deleted", old.get("Attributes"))
            except ClientError as exc:
                outcome[key] = ("refused", exc.response["Error"]["Code"])
            landed.set()

    a_keys = [a for a, _ in pairs]
    futures = [pool.submit(delete, a_keys[j::DELETERS]) for j in range(DELETERS)]
    futures.append(pool.submit(transact))
    for f in futures:
        f.result(timeout=120)
    missing = [k for k in ["tx"] + a_keys if k not in outcome]
    assert not missing, f"round {r}: racers {missing!r} did not finish"

    tx = outcome["tx"]
    committed = tx is None
    if not committed:
        code, reasons = tx
        assert code == "TransactionCanceledException", (
            f"round {r}: the transaction was refused with {code!r}")
        assert len(reasons) == len(keys) and "TransactionConflict" in reasons, (
            f"round {r}: the cancelled transaction gave reasons {reasons!r}")
        assert set(reasons) <= {"TransactionConflict", "None"}, (
            f"round {r}: the cancelled transaction gave reasons {reasons!r}")

    for a, b in pairs:
        final_a, final_b = _read(ddb, table, a), _read(ddb, table, b)
        want_b = dict(_seed(b), v={"N": "1"}) if committed else _seed(b)
        assert final_b == want_b, (
            f"round {r}: transaction committed={committed}, but {b} is {final_b!r}, "
            f"expected {want_b!r}")

        bumped_a = dict(_seed(a), v={"N": "1"})
        kind, detail = outcome[a]
        if kind == "refused":
            assert detail == "TransactionConflictException", (
                f"round {r}: the delete of {a} was refused with {detail!r}")
            want_a = bumped_a if committed else _seed(a)
            assert final_a == want_a, (
                f"round {r}: the delete of {a} was refused, but {a} is {final_a!r}, "
                f"expected {want_a!r}")
        elif not committed:
            # The transaction wrote nothing, so the delete removed the seeded item for good.
            assert detail == _seed(a), f"round {r}: the delete of {a} removed {detail!r}"
            assert final_a is None, f"round {r}: {a} survived its delete as {final_a!r}"
        elif detail == bumped_a:
            # The delete saw the transaction's write, so it ran second and nothing remains.
            assert final_a is None, f"round {r}: {a} survived a later delete as {final_a!r}"
        else:
            # The delete ran first; the transaction's update then creates a fresh item.
            assert detail == _seed(a), f"round {r}: the delete of {a} removed {detail!r}"
            fresh_a = {"pk": {"S": a}, "v": {"N": "1"}}
            assert final_a == fresh_a, (
                f"round {r}: the delete of {a} ran first, but {a} is {final_a!r}, "
                f"expected {fresh_a!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
