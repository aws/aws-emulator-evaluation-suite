"""transact-get-items-meeting-an-in-flight-write-rejected."""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-get-items-meeting-an-in-flight-write-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]

CANCELLED = "TransactionCanceledException"
CONFLICT_REASON = "TransactionConflict"
NO_REASON = "None"
PAIR = ({"pk": {"S": "pair#left"}}, {"pk": {"S": "pair#right"}})
WRITERS = 6
READERS = 4
READS_EACH = 2
# The contention stops at the first cancelled read, or after this many rounds.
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


def _delete_table_and_wait(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _cancel_text(reason_codes):
    return ("Transaction cancelled, please refer cancellation reasons for specific reasons "
            f"[{', '.join(reason_codes)}]")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """TransactGetItems meeting an in-flight TransactWriteItems on its items is cancelled with
    TransactionConflict reasons, and every read it completes sees both items of one write.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html
    """
    ddb = ctx.client("dynamodb")
    # One attempt per call, so each cancellation AWS returns is seen.
    direct = ctx.client("dynamodb", config=Config(retries={"mode": "standard", "max_attempts": 1},
                                                  max_pool_connections=16))
    table = ctx.unique_name("sim2real-ddb-txgetconflict-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_table_and_wait(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    def write_version(version):
        return [{"Put": {"TableName": table, "Item": {**key, "version": {"N": str(version)}}}}
                for key in PAIR]

    read_pair = [{"Get": {"TableName": table, "Key": key}} for key in PAIR]

    def versions(resp):
        return tuple(r.get("Item", {}).get("version", {}).get("N") for r in resp["Responses"])

    # Positive control: with nothing in flight, the read returns the pair one write left.
    direct.transact_write_items(TransactItems=write_version(0))
    seen = versions(direct.transact_get_items(TransactItems=read_pair))
    assert seen == ("0", "0"), f"an uncontended read returns both items at version 0, got {seen!r}"

    lock = threading.Lock()
    cancelled_reads, completed_reads, writer_codes = [], [], []
    committed_versions = {0}

    for rnd in range(ROUNDS):
        barrier = threading.Barrier(WRITERS + READERS)

        def writer(n, rnd=rnd, barrier=barrier):
            version = 1 + rnd * WRITERS + n
            barrier.wait(timeout=30)
            try:
                direct.transact_write_items(TransactItems=write_version(version))
            except ClientError as exc:
                with lock:
                    writer_codes.append(exc.response.get("Error", {}).get("Code"))
                return
            with lock:
                committed_versions.add(version)

        def reader(_, barrier=barrier):
            barrier.wait(timeout=30)
            for _read in range(READS_EACH):
                try:
                    resp = direct.transact_get_items(TransactItems=read_pair)
                except ClientError as exc:
                    err = exc.response.get("Error", {})
                    reasons = [r.get("Code") for r in exc.response.get("CancellationReasons", [])]
                    with lock:
                        cancelled_reads.append((err.get("Code"), err.get("Message"), tuple(reasons)))
                    continue
                with lock:
                    completed_reads.append(versions(resp))

        with ThreadPoolExecutor(max_workers=WRITERS + READERS) as pool:
            tasks = [pool.submit(writer, n) for n in range(WRITERS)]
            tasks += [pool.submit(reader, n) for n in range(READERS)]
            for task in tasks:
                task.result()
        if cancelled_reads:
            break

    assert cancelled_reads, (
        f"no TransactGetItems was cancelled across {ROUNDS!r} rounds of {WRITERS!r} concurrent "
        f"writes to the same items; expected {CANCELLED!r} with {CONFLICT_REASON!r}")
    for code, message, reasons in cancelled_reads:
        assert code == CANCELLED, f"a read meeting an in-flight write is {CANCELLED!r}, got {code!r}"
        assert len(reasons) == len(PAIR), f"one cancellation reason per read item, got {reasons!r}"
        assert CONFLICT_REASON in reasons, f"a conflicted read names {CONFLICT_REASON!r}, got {reasons!r}"
        others = [r for r in reasons if r != CONFLICT_REASON]
        assert others.count(NO_REASON) == len(others), (
            f"an item that did not conflict carries reason {NO_REASON!r}, got {reasons!r}")
        assert message == _cancel_text(reasons), (
            f"the message lists the reasons in item order: expected {_cancel_text(reasons)!r}, "
            f"got {message!r}")

    odd_writers = sorted({c for c in writer_codes if c != CANCELLED})
    assert not odd_writers, f"a write that loses is cancelled as {CANCELLED!r}; got {odd_writers!r}"
    torn = [v for v in completed_reads if v[0] != v[1] or int(v[0]) not in committed_versions]
    assert not torn, (
        f"a completed TransactGetItems returns both items of one committed write; got torn or "
        f"uncommitted pairs {torn!r}")

    # Restore: once the writers are done, the identical read completes and both items agree.
    final = versions(direct.transact_get_items(TransactItems=read_pair))
    assert final[0] == final[1] and int(final[0]) in committed_versions, (
        f"after the writes, the read returns one committed version for both items, got {final!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
