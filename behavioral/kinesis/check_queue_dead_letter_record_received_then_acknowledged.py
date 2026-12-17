"""queue-dead-letter-record-received-then-acknowledged."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-dead-letter-record-received-then-acknowledged"
GROUP = "queues"
SERVICES = ["kinesis"]

_DELIVERY_WAIT_S = 300
_RECORD_ID = re.compile(r"^[a-z0-9]{1,64}$")


def _phase_budget(ctx) -> float:
    """How long one receive phase may wait: the delivery allowance, within the time left."""
    return max(30.0, min(_DELIVERY_WAIT_S, ctx.time_left() - 60))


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


def _stream_arn_when_active(kin, name: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        summary = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary["StreamARN"]
        if time.monotonic() > deadline:
            raise AssertionError(f"stream is {summary['StreamStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _queue_when_active(kin, arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        queue = kin.describe_queue(QueueARN=arn)["QueueDescription"]
        if queue["QueueStatus"] == "ACTIVE":
            return queue
        if time.monotonic() > deadline:
            raise AssertionError(f"queue is {queue['QueueStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_queue(kin, arn: str) -> None:
    """DeleteQueue, then poll DescribeQueue until it answers not-found."""
    kin.delete_queue(QueueARN=arn)
    deadline = time.monotonic() + 45
    while True:
        try:
            kin.describe_queue(QueueARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("DescribeQueue still finds the queue 45s after DeleteQueue")
        time.sleep(2)


def _collect(what: str, receive, arn: str, keys: set, hide_s: int, budget_s: float, log: list,
             also=None, also_log=None) -> dict:
    """The latest record per partition key until all of ``keys`` came; every record goes in ``log``.

    ``also``, when given, is a second receive run each round, its records kept in ``also_log``.
    """
    latest: dict = {}
    deadline = time.monotonic() + budget_s
    while not keys <= set(latest):
        batch = receive(QueueARN=arn, Limit=10, WaitTimeSeconds=10, VisibilityTimeoutSeconds=hide_s)
        for rec in batch["QueueRecords"]:
            log.append(rec)
            latest[rec["PartitionKey"]] = rec
        if also is not None:
            also_log.extend(also(QueueARN=arn, Limit=10, WaitTimeSeconds=1)["QueueRecords"])
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: got keys {sorted(latest)!r} while waiting for {sorted(keys)!r}")
    return latest


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With MaxReceiveCount 1, a record not acknowledged becomes a dead-letter record carrying the
    same id, key and data; acknowledging it discards it while an unacknowledged one returns.
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-behav-kq-dlq-")
    kin.create_stream(
        StreamName=name, StreamModeDetails={"StreamMode": "ON_DEMAND"}, Tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(
        _teardown(
            lambda: kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    stream_arn = _stream_arn_when_active(kin, name, max(30.0, ctx.time_left() * 0.25))

    queue = kin.create_queue(
        QueueName=name,
        StreamConfigurationList=[
            {"StreamARN": stream_arn, "StartingPosition": {"Type": "TRIM_HORIZON"}}
        ],
        QueueAttributes={"DeadLetterConfiguration": {"TargetType": "BUILT_IN", "MaxReceiveCount": 1}},
        Tags={"sim2real": CHECK},
    )["QueueDescription"]
    queue_arn = queue["QueueARN"]
    ctx.on_cleanup(
        _teardown(lambda arn=queue_arn: _remove_queue(kin, arn), "ResourceNotFoundException")
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kinesis:{ctx.region}:{ctx.account}:queue/\S+", queue_arn
    ), f"QueueARN has an unexpected shape: {queue_arn!r}"
    active = _queue_when_active(kin, queue_arn, max(30.0, ctx.time_left() * 0.25))
    dead_letter = active["QueueAttributes"]["DeadLetterConfiguration"]
    assert dead_letter == {"TargetType": "BUILT_IN", "MaxReceiveCount": 1}, (
        f"DescribeQueue reports DeadLetterConfiguration {dead_letter!r}"
    )

    bodies = {"discard": b"payload to discard", "linger": b"payload left alone"}
    for key, data in bodies.items():
        kin.put_record(StreamARN=stream_arn, PartitionKey=key, Data=data)

    log: list = []
    live = _collect("live receive", kin.receive_queue_records, queue_arn, set(bodies), 5,
                    _phase_budget(ctx), log)
    for key in bodies:
        assert _RECORD_ID.fullmatch(live[key]["RecordId"]), f"RecordId shape {live[key]['RecordId']!r}"

    dead_log: list = []
    relived: list = []
    dead = _collect("dead-letter receive", kin.receive_dead_letter_queue_records, queue_arn,
                    set(bodies), 60, _phase_budget(ctx), dead_log,
                    also=kin.receive_queue_records, also_log=relived)
    # With MaxReceiveCount 1, neither record may be delivered a second time on the live path.
    assert relived == [], f"ReceiveQueueRecords redelivered {len(relived)} record(s) past MaxReceiveCount"
    for key, data in bodies.items():
        rec = dead[key]
        assert rec["RecordId"] == live[key]["RecordId"], f"dead-letter {key!r} has a new RecordId"
        assert rec["Data"] == data, f"dead-letter {key!r} carried {rec['Data']!r}, wrote {data!r}"
        assert rec["ReceiptHandle"] != live[key]["ReceiptHandle"], (
            f"dead-letter delivery of {key!r} reused the live receipt handle"
        )

    normal = kin.receive_queue_records(QueueARN=queue_arn, Limit=10, WaitTimeSeconds=1)
    assert normal["QueueRecords"] == [], (
        f"ReceiveQueueRecords still returned {len(normal['QueueRecords'])} dead-letter record(s)"
    )

    handle = dead["discard"]["ReceiptHandle"]
    ack = kin.acknowledge_dead_letter_queue_records(
        QueueARN=queue_arn, Entries=[{"ReceiptHandle": handle}]
    )
    assert ack["Failed"] == [], f"dead-letter acknowledgement failed: {ack['Failed']!r}"
    assert [e["ReceiptHandle"] for e in ack["Successful"]] == [handle], (
        f"Successful named {len(ack['Successful'])} handle(s), not the one acknowledged"
    )

    # The unacknowledged dead-letter record coming back bounds the window for the discarded one.
    later: list = []
    back = _collect("dead-letter return", kin.receive_dead_letter_queue_records, queue_arn, {"linger"}, 5,
                    _phase_budget(ctx), later)
    assert back["linger"]["RecordId"] == dead["linger"]["RecordId"], "the dead-letter id changed"
    assert back["linger"]["Data"] == bodies["linger"], f"returned data {back['linger']['Data']!r}"
    discarded = [r for r in later if r["PartitionKey"] == "discard"]
    assert discarded == [], f"the acknowledged dead-letter record came back {len(discarded)} time(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
