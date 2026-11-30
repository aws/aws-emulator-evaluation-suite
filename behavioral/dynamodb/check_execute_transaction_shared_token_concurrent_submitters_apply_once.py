"""execute-transaction-shared-token-concurrent-submitters-apply-once."""
from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-transaction-shared-token-concurrent-submitters-apply-once"
GROUP = "transactions"
SERVICES = ["dynamodb"]

_CALLERS = 5
_KEYS_PER_TXN = 25
_ATTEMPTS = 3
_IN_PROGRESS = "Transaction from previous request is still in progress"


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """One ClientRequestToken sent by several concurrent ExecuteTransaction callers commits once:
    every item is incremented exactly once, a caller succeeds, and any caller refused while the
    transaction runs gets TransactionInProgressException with its documented message.
    """
    # Each submission is sent exactly once, so a refusal reaches the check instead of a retry.
    once = ctx.client("dynamodb", config=Config(retries={"total_max_attempts": 1},
                                                max_pool_connections=_CALLERS))
    ddb = ctx.client("dynamodb")

    table = ctx.unique_name("sim2real-ettok-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    statement = f'UPDATE "{table}" SET applied = applied + ? WHERE pk = ?'
    refused: list[tuple[str, str]] = []
    for attempt in range(_ATTEMPTS):
        keys = [f"a{attempt}-k{i:02d}" for i in range(_KEYS_PER_TXN)]
        written = ddb.batch_write_item(RequestItems={table: [
            {"PutRequest": {"Item": {"pk": {"S": k}, "applied": {"N": "0"}}}} for k in keys
        ]})
        assert not written.get("UnprocessedItems"), (
            f"seeding attempt {attempt} left {len(written['UnprocessedItems'].get(table, []))} "
            "items unprocessed"
        )
        token = str(uuid.uuid4())
        txn = [{"Statement": statement, "Parameters": [{"N": "1"}, {"S": k}]} for k in keys]

        def _submit(_):
            try:
                once.execute_transaction(TransactStatements=txn, ClientRequestToken=token)
            except ClientError as exc:
                return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
            return None

        with ThreadPoolExecutor(max_workers=_CALLERS) as pool:
            outcomes = list(pool.map(_submit, range(_CALLERS)))
        losers = [o for o in outcomes if o is not None]
        refused.extend(losers)
        assert len(losers) < _CALLERS, (
            f"attempt {attempt}: every one of {_CALLERS} submissions was refused: {losers!r}"
        )

        stored = ddb.batch_get_item(RequestItems={table: {
            "Keys": [{"pk": {"S": k}} for k in keys], "ConsistentRead": True,
        }})
        assert not stored.get("UnprocessedKeys"), f"attempt {attempt}: reads were left unprocessed"
        counts = {it["pk"]["S"]: it["applied"]["N"] for it in stored["Responses"][table]}
        wrong = {k: n for k, n in counts.items() if n != "1"}
        assert len(counts) == _KEYS_PER_TXN and not wrong, (
            f"attempt {attempt}: {len(counts)} of {_KEYS_PER_TXN} items read back and "
            f"{len(wrong)} were applied other than once: {sorted(set(wrong.values()))!r}; one "
            f"token sent by {_CALLERS} callers must commit exactly once"
        )

    odd = [o for o in refused if o != ("TransactionInProgressException", _IN_PROGRESS)]
    assert odd == [], (
        f"a concurrent submission of one token may be refused only as an in-progress "
        f"transaction; got {odd!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
