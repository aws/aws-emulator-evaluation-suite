"""queue-dead-letter-acknowledge-batch-fails-only-the-live-handle-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-dead-letter-acknowledge-batch-fails-only-the-live-handle-rejected"
GROUP = "queues"
SERVICES = ["kinesis"]

# A queue on a new stream can take about a minute to deliver its first records.
_DELIVERY_WAIT_S = 300

_FROM_NORMAL_PATH = "The receipt handle was returned by ReceiveQueueRecords."
_NOT_IN_FLIGHT = "The record does not exist or is not available for visibility timeout update."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _phase_s(ctx) -> float:
    """One delivery phase's allowance, kept inside the time the check has left."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(30.0, min(_DELIVERY_WAIT_S, left - 90))


def _wait_stream(kin, name: str, budget_s: float) -> str:
    end = time.monotonic() + budget_s
    while True:
        desc = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if desc["StreamStatus"] == "ACTIVE":
            return desc["StreamARN"]
        if time.monotonic() > end:
            raise AssertionError(f"stream still {desc['StreamStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _wait_queue(kin, arn: str, budget_s: float) -> None:
    end = time.monotonic() + budget_s
    while True:
        status = kin.describe_queue(QueueARN=arn)["QueueDescription"]["QueueStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > end:
            raise AssertionError(f"queue still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_queue_and_wait(kin, arn: str) -> None:
    """The stream refuses deletion while a queue is attached, so wait for the queue to go."""
    kin.delete_queue(QueueARN=arn)
    end = time.monotonic() + 40
    while True:
        try:
            kin.describe_queue(QueueARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("DescribeQueue still answers 40s after DeleteQueue")
        time.sleep(2)


def _receive_keys(kin, arn: str, keys: set, budget_s: float, seen: list) -> dict:
    """Receive until every partition key in ``keys`` arrived; every record lands in ``seen``."""
    found: dict = {}
    end = time.monotonic() + budget_s
    while not keys <= set(found):
        out = kin.receive_queue_records(
            QueueARN=arn, Limit=10, WaitTimeSeconds=5, VisibilityTimeoutSeconds=120
        )
        for rec in out["QueueRecords"]:
            seen.append(rec)
            found[rec["PartitionKey"]] = rec
        if time.monotonic() > end:
            raise AssertionError(f"received keys {sorted(found)!r}, waiting for {sorted(keys)!r}")
    return found


def _dead_letter_keys(kin, arn: str, keys: set, budget_s: float, live_seen: list) -> dict:
    """Receive dead-letter records until every key in ``keys`` arrived.

    Each round also receives on the normal path, whose records land in ``live_seen``.
    """
    found: dict = {}
    end = time.monotonic() + budget_s
    while not keys <= set(found):
        live_seen.extend(
            kin.receive_queue_records(QueueARN=arn, Limit=10, WaitTimeSeconds=1)["QueueRecords"]
        )
        out = kin.receive_dead_letter_queue_records(
            QueueARN=arn, Limit=10, WaitTimeSeconds=5, VisibilityTimeoutSeconds=120
        )
        for rec in out["QueueRecords"]:
            found[rec["PartitionKey"]] = rec
        if time.monotonic() > end:
            raise AssertionError(
                f"dead-letter keys {sorted(found)!r}, waiting for {sorted(keys)!r}"
            )
    return found


def _setup(ctx, kin, prefix: str, payloads: dict, live_key: str):
    """A stream and a MaxReceiveCount-1 queue whose records, but ``live_key``, are dead-lettered."""
    name = ctx.unique_name(prefix)
    kin.create_stream(
        StreamName=name, StreamModeDetails={"StreamMode": "ON_DEMAND"}, Tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(_teardown(lambda: kin.delete_stream(StreamName=name), "ResourceNotFoundException"))
    stream_arn = _wait_stream(kin, name, 120)
    queue_arn = kin.create_queue(
        QueueName=name,
        StreamConfigurationList=[
            {"StreamARN": stream_arn, "StartingPosition": {"Type": "TRIM_HORIZON"}}
        ],
        QueueAttributes={
            "VisibilityTimeoutSeconds": 120,
            "DeadLetterConfiguration": {"TargetType": "BUILT_IN", "MaxReceiveCount": 1},
        },
        Tags={"sim2real": CHECK},
    )["QueueDescription"]["QueueARN"]
    ctx.on_cleanup(
        _teardown(lambda arn=queue_arn: _delete_queue_and_wait(kin, arn), "ResourceNotFoundException")
    )
    _wait_queue(kin, queue_arn, 120)
    for key, data in payloads.items():
        kin.put_record(StreamARN=stream_arn, PartitionKey=key, Data=data)
    seen: list = []
    live = _receive_keys(kin, queue_arn, set(payloads), _phase_s(ctx), seen)
    # One receive spends MaxReceiveCount: releasing a record sends it to the dead-letter path,
    # while the live record is held in flight long enough to outlast the check.
    vis = kin.update_queue_records_visibility(
        QueueARN=queue_arn,
        Entries=[{"ReceiptHandle": rec["ReceiptHandle"],
                  "VisibilityTimeoutSeconds": 900 if key == live_key else 0}
                 for key, rec in live.items()],
    )
    assert vis["Failed"] == [], f"visibility changes failed: {vis['Failed']!r}"
    relived: list = []
    dead = _dead_letter_keys(kin, queue_arn, set(payloads) - {live_key},
                             _phase_s(ctx), relived)
    assert relived == [], (
        f"the normal path delivered {len(relived)} record(s) past MaxReceiveCount 1"
    )
    for key, rec in dead.items():
        assert rec["RecordId"] == live[key]["RecordId"], f"dead-letter {key!r} has a new RecordId"
        assert rec["Data"] == payloads[key], f"dead-letter {key!r} carried {rec['Data']!r}"
    return queue_arn, live, dead


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A dead-letter acknowledgement batch with a normal-path handle between two dead-letter handles
    acknowledges both dead-letter records and fails only that handle, saying where it came from.
    """
    kin = ctx.client("kinesis")
    payloads = {"dead-one": b"first dead letter", "dead-two": b"second dead letter",
                "dead-kept": b"dead letter kept", "live": b"live record"}
    queue_arn, live, dead = _setup(ctx, kin, "sim2real-behav-kq-dlmix-", payloads, "live")
    live_handle = live["live"]["ReceiptHandle"]

    ack = kin.acknowledge_dead_letter_queue_records(
        QueueARN=queue_arn,
        Entries=[{"ReceiptHandle": dead["dead-one"]["ReceiptHandle"]},
                 {"ReceiptHandle": live_handle},
                 {"ReceiptHandle": dead["dead-two"]["ReceiptHandle"]}],
    )
    acked = sorted(e["ReceiptHandle"] for e in ack["Successful"])
    want = sorted([dead["dead-one"]["ReceiptHandle"], dead["dead-two"]["ReceiptHandle"]])
    assert acked == want, f"Successful held {len(acked)} handle(s); expected the two dead-letter ones"
    assert ack["Failed"] == [
        {"ReceiptHandle": live_handle, "ErrorCode": "InvalidArgumentException",
         "ErrorMessage": _FROM_NORMAL_PATH}
    ], f"Failed was {ack['Failed']!r}"

    # Only the unacknowledged dead-letter record still accepts a visibility change.
    vis = kin.update_dead_letter_queue_records_visibility(
        QueueARN=queue_arn,
        Entries=[{"ReceiptHandle": dead[k]["ReceiptHandle"], "VisibilityTimeoutSeconds": 0}
                 for k in ("dead-one", "dead-two", "dead-kept")],
    )
    assert [e["ReceiptHandle"] for e in vis["Successful"]] == [dead["dead-kept"]["ReceiptHandle"]], (
        f"visibility change succeeded for {len(vis['Successful'])} handle(s), expected the kept one"
    )
    refused = {e["ReceiptHandle"]: (e["ErrorCode"], e["ErrorMessage"]) for e in vis["Failed"]}
    expected = ("InvalidArgumentException", _NOT_IN_FLIGHT)
    assert refused == {dead["dead-one"]["ReceiptHandle"]: expected,
                       dead["dead-two"]["ReceiptHandle"]: expected}, (
        f"visibility refusals were {sorted(refused.values())!r} for {len(refused)} handle(s)"
    )

    # The refused live handle was not consumed: the live record is still in flight.
    held = kin.update_queue_records_visibility(
        QueueARN=queue_arn, Entries=[{"ReceiptHandle": live_handle, "VisibilityTimeoutSeconds": 900}]
    )
    assert held["Failed"] == [], f"the live record refused a visibility change: {held['Failed']!r}"

    relived: list = []
    back = _dead_letter_keys(kin, queue_arn, {"dead-kept"}, _phase_s(ctx), relived)
    tail = kin.receive_dead_letter_queue_records(QueueARN=queue_arn, Limit=10, WaitTimeSeconds=3)
    assert back["dead-kept"]["RecordId"] == dead["dead-kept"]["RecordId"], "kept record id changed"
    returned = sorted(r["PartitionKey"] for r in tail["QueueRecords"])
    assert returned == [], f"dead-letter records came back after acknowledgement: {returned!r}"
    assert relived == [], f"the normal path delivered {len(relived)} record(s) while one was held"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
