"""queue-acknowledged-record-is-not-redelivered."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-acknowledged-record-is-not-redelivered"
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


def _wait_stream_active(kin, name: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        desc = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if desc["StreamStatus"] == "ACTIVE":
            return desc["StreamARN"]
        if time.monotonic() > deadline:
            raise AssertionError(f"stream still {desc['StreamStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _wait_queue_active(kin, arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = kin.describe_queue(QueueARN=arn)["QueueDescription"]
        if desc["QueueStatus"] == "ACTIVE":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"queue still {desc['QueueStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_queue(kin, arn: str) -> None:
    """Delete the queue and wait until DescribeQueue no longer finds it."""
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
            raise AssertionError("queue still described 45s after DeleteQueue")
        time.sleep(2)


def _receive_until(kin, arn: str, want: set, hide_s: int, budget_s: float, seen: list) -> dict:
    """Latest delivery of each key in ``want``, each hidden ``hide_s``; every record into ``seen``."""
    got: dict = {}
    deadline = time.monotonic() + budget_s
    while not want <= set(got):
        out = kin.receive_queue_records(
            QueueARN=arn, Limit=10, WaitTimeSeconds=20, VisibilityTimeoutSeconds=hide_s
        )
        for rec in out["QueueRecords"]:
            seen.append(rec)
            got[rec["PartitionKey"]] = rec
        if time.monotonic() > deadline:
            raise AssertionError(f"received keys {sorted(got)!r}, still waiting for {sorted(want)!r}")
    return got


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A queue delivers each stream record with its data and key; an acknowledged record is not
    delivered again, while its unacknowledged twin returns after its visibility timeout.
    """
    kin = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-behav-kq-ack-")
    kin.create_stream(
        StreamName=stream,
        StreamModeDetails={"StreamMode": "ON_DEMAND"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    stream_arn = _wait_stream_active(kin, stream, max(30.0, ctx.time_left() * 0.3))

    created = kin.create_queue(
        QueueName=stream,
        StreamConfigurationList=[
            {"StreamARN": stream_arn, "StartingPosition": {"Type": "TRIM_HORIZON"}}
        ],
        Tags={"sim2real": CHECK},
    )["QueueDescription"]
    queue_arn = created["QueueARN"]
    ctx.on_cleanup(
        _teardown(lambda arn=queue_arn: _delete_queue(kin, arn), "ResourceNotFoundException")
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kinesis:{ctx.region}:{ctx.account}:queue/\S+", queue_arn
    ), f"QueueARN has an unexpected shape: {queue_arn!r}"
    assert created["QueueName"] == stream, f"QueueName echoed as {created['QueueName']!r}"
    _wait_queue_active(kin, queue_arn, max(30.0, ctx.time_left() * 0.3))

    payloads = {"acked": b"first record body", "kept": b"second record body"}
    for key, data in payloads.items():
        kin.put_record(StreamARN=stream_arn, PartitionKey=key, Data=data)

    seen: list = []
    first = _receive_until(kin, queue_arn, set(payloads), 60, _phase_budget(ctx), seen)
    for key, data in payloads.items():
        rec = first[key]
        assert rec["Data"] == data, f"record {key!r} carried {rec['Data']!r}, wrote {data!r}"
        assert _RECORD_ID.fullmatch(rec["RecordId"]), f"RecordId shape {rec['RecordId']!r}"
        handle = rec["ReceiptHandle"]
        assert isinstance(handle, str) and handle, f"record {key!r} receipt handle {handle!r}"
        earliest = next(r for r in seen if r["PartitionKey"] == key)
        assert earliest["ReceiveCount"] == 1, (
            f"first delivery of {key!r} had ReceiveCount {earliest['ReceiveCount']!r}"
        )

    assert first["acked"]["ReceiptHandle"] != first["kept"]["ReceiptHandle"], (
        "the two records were delivered with the same receipt handle"
    )
    handle = first["acked"]["ReceiptHandle"]
    ack = kin.acknowledge_queue_records(QueueARN=queue_arn, Entries=[{"ReceiptHandle": handle}])
    assert ack["Failed"] == [], f"acknowledgement failed: {ack['Failed']!r}"
    assert [e["ReceiptHandle"] for e in ack["Successful"]] == [handle], (
        f"Successful named {len(ack['Successful'])} handle(s), not the one acknowledged"
    )

    # The unacknowledged record returning bounds the window in which the acknowledged one could.
    after: list = []
    again = _receive_until(kin, queue_arn, {"kept"}, 5, _phase_budget(ctx), after)
    kept = again["kept"]
    assert kept["RecordId"] == first["kept"]["RecordId"], "redelivery changed the RecordId"
    assert kept["Data"] == payloads["kept"], f"redelivered data {kept['Data']!r}"
    expected = first["kept"]["ReceiveCount"] + 1
    assert kept["ReceiveCount"] == expected, (
        f"redelivery had ReceiveCount {kept['ReceiveCount']!r}, expected {expected}"
    )
    assert kept["ReceiptHandle"] != first["kept"]["ReceiptHandle"], (
        "the redelivery reused the first delivery's receipt handle"
    )
    # A second return of the twin, past its short hide, waits beyond any visibility the
    # acknowledged record had left; the acknowledged record must be absent from both phases.
    later = _receive_until(kin, queue_arn, {"kept"}, 5, _phase_budget(ctx), after)["kept"]
    assert later["RecordId"] == first["kept"]["RecordId"], "the second redelivery changed the RecordId"
    assert later["ReceiveCount"] == expected + 1, (
        f"second redelivery had ReceiveCount {later['ReceiveCount']!r}, expected {expected + 1}"
    )
    redelivered = [r["PartitionKey"] for r in after if r["PartitionKey"] == "acked"]
    assert redelivered == [], f"the acknowledged record was delivered again {len(redelivered)} time(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
