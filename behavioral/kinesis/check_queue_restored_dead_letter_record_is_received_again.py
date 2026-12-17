"""queue-restored-dead-letter-record-is-received-again."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-restored-dead-letter-record-is-received-again"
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


def _active_stream(kin, stream: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        s = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
        if s["StreamStatus"] == "ACTIVE":
            return s["StreamARN"]
        if time.monotonic() > deadline:
            raise AssertionError(f"stream status {s['StreamStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _active_queue(kin, arn: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = kin.describe_queue(QueueARN=arn)["QueueDescription"]["QueueStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"queue status {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_queue(kin, arn: str) -> None:
    """Delete the queue; return once DescribeQueue reports it not found."""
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
            raise AssertionError("the queue is still described 45s after its deletion")
        time.sleep(2)


def _gather(what: str, receive, arn: str, keys: set, hide_s: int, budget_s: float, trail: list,
            side=None, side_trail=None) -> dict:
    """Each key's latest record until every key in ``keys`` arrived; all records go to ``trail``.

    ``side``, when given, is a second receive run each round, its records kept in ``side_trail``.
    """
    found: dict = {}
    deadline = time.monotonic() + budget_s
    while not keys <= set(found):
        resp = receive(QueueARN=arn, Limit=10, WaitTimeSeconds=10, VisibilityTimeoutSeconds=hide_s)
        for rec in resp["QueueRecords"]:
            trail.append(rec)
            found[rec["PartitionKey"]] = rec
        if side is not None:
            side_trail.extend(side(QueueARN=arn, Limit=10, WaitTimeSeconds=1)["QueueRecords"])
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: have keys {sorted(found)!r}, waiting for {sorted(keys)!r}")
    return found


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Restoring a dead-letter record returns it to ReceiveQueueRecords with a reset receive count,
    while a dead-letter record that was not restored stays on the dead-letter path.
    """
    kin = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-behav-kq-restore-")
    kin.create_stream(
        StreamName=stream, StreamModeDetails={"StreamMode": "ON_DEMAND"}, Tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(
        _teardown(
            lambda: kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    stream_arn = _active_stream(kin, stream, max(30.0, ctx.time_left() * 0.25))

    queue_arn = kin.create_queue(
        QueueName=stream,
        StreamConfigurationList=[
            {"StreamARN": stream_arn, "StartingPosition": {"Type": "TRIM_HORIZON"}}
        ],
        QueueAttributes={"DeadLetterConfiguration": {"TargetType": "BUILT_IN", "MaxReceiveCount": 1}},
        Tags={"sim2real": CHECK},
    )["QueueDescription"]["QueueARN"]
    ctx.on_cleanup(_teardown(lambda arn=queue_arn: _drop_queue(kin, arn), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kinesis:{ctx.region}:{ctx.account}:queue/\S+", queue_arn
    ), f"QueueARN has an unexpected shape: {queue_arn!r}"
    _active_queue(kin, queue_arn, max(30.0, ctx.time_left() * 0.25))

    data = {"restored": b"retry after the fix", "parked": b"left in dead letter"}
    for key, body in data.items():
        kin.put_record(StreamARN=stream_arn, PartitionKey=key, Data=body)

    trail: list = []
    first = _gather("live receive", kin.receive_queue_records, queue_arn, set(data), 5,
                    _phase_budget(ctx), trail)
    for key in data:
        assert _RECORD_ID.fullmatch(first[key]["RecordId"]), f"RecordId shape {first[key]['RecordId']!r}"
    second: list = []
    dead = _gather("dead-letter receive", kin.receive_dead_letter_queue_records, queue_arn,
                   set(data), 60, _phase_budget(ctx), trail,
                   side=kin.receive_queue_records, side_trail=second)
    assert second == [], f"{len(second)} record(s) came back live past MaxReceiveCount 1"
    for key in data:
        assert dead[key]["RecordId"] == first[key]["RecordId"], f"dead-letter {key!r} has a new RecordId"

    handle = dead["restored"]["ReceiptHandle"]
    out = kin.restore_dead_letter_queue_records(QueueARN=queue_arn, Entries=[{"ReceiptHandle": handle}])
    assert out["Failed"] == [], f"restore failed: {out['Failed']!r}"
    assert [e["ReceiptHandle"] for e in out["Successful"]] == [handle], (
        f"Successful named {len(out['Successful'])} handle(s), not the one restored"
    )

    live: list = []
    back = _gather("restored receive", kin.receive_queue_records, queue_arn, {"restored"}, 30,
                   _phase_budget(ctx), live)
    rec = back["restored"]
    assert rec["RecordId"] == dead["restored"]["RecordId"], "the restored record has a new RecordId"
    assert rec["Data"] == data["restored"], f"restored record carried {rec['Data']!r}"
    assert rec["ReceiveCount"] == 1, f"restored record's ReceiveCount is {rec['ReceiveCount']!r}, not reset"
    leaked = [r for r in live if r["PartitionKey"] == "parked"]
    assert leaked == [], f"the unrestored record reached ReceiveQueueRecords {len(leaked)} time(s)"
    ack = kin.acknowledge_queue_records(
        QueueARN=queue_arn, Entries=[{"ReceiptHandle": rec["ReceiptHandle"]}]
    )
    assert ack["Failed"] == [], f"acknowledging the restored record failed: {ack['Failed']!r}"

    still: list = []
    parked = _gather("parked return", kin.receive_dead_letter_queue_records, queue_arn, {"parked"}, 5,
                     _phase_budget(ctx), still)
    assert parked["parked"]["RecordId"] == dead["parked"]["RecordId"], "the parked record's id changed"
    returned = [r for r in still if r["PartitionKey"] == "restored"]
    assert returned == [], f"the restored record was back on the dead-letter path {len(returned)} time(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
