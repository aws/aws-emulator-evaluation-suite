"""queue-acknowledge-batch-fails-only-the-forged-entry-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-acknowledge-batch-fails-only-the-forged-entry-rejected"
GROUP = "queues"
SERVICES = ["kinesis"]

# A queue on a new stream can take about a minute to deliver its first records.
_DELIVERY_WAIT_S = 300

_FORGED = "Zm9yZ2VkLWJ5LXRoZS1jYWxsZXI="
_INVALID_HANDLE = "The receipt handle is not valid."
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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A batch acknowledging two live handles around a forged one acknowledges both live records and
    lists only the forged handle in Failed with its reason; the unacknowledged twin stays in flight.
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-behav-kq-ackmix-")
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
            "DeadLetterConfiguration": {"TargetType": "BUILT_IN", "MaxReceiveCount": 5},
        },
        Tags={"sim2real": CHECK},
    )["QueueDescription"]["QueueARN"]
    ctx.on_cleanup(
        _teardown(lambda arn=queue_arn: _delete_queue_and_wait(kin, arn), "ResourceNotFoundException")
    )
    _wait_queue(kin, queue_arn, 120)

    payloads = {"first": b"first acknowledged", "second": b"second acknowledged",
                "kept": b"left in flight"}
    for key, data in payloads.items():
        kin.put_record(StreamARN=stream_arn, PartitionKey=key, Data=data)
    seen: list = []
    recs = _receive_keys(kin, queue_arn, set(payloads), _phase_s(ctx), seen)
    for key, data in payloads.items():
        assert recs[key]["Data"] == data, f"{key!r} arrived as {recs[key]['Data']!r}, wrote {data!r}"
    handle = {key: rec["ReceiptHandle"] for key, rec in recs.items()}

    ack = kin.acknowledge_queue_records(
        QueueARN=queue_arn,
        Entries=[{"ReceiptHandle": handle["first"]}, {"ReceiptHandle": _FORGED},
                 {"ReceiptHandle": handle["second"]}],
    )
    acked = sorted(e["ReceiptHandle"] for e in ack["Successful"])
    assert acked == sorted([handle["first"], handle["second"]]), (
        f"Successful held {len(acked)} handle(s); expected exactly the two live ones"
    )
    assert ack["Failed"] == [
        {"ReceiptHandle": _FORGED, "ErrorCode": "InvalidArgumentException",
         "ErrorMessage": _INVALID_HANDLE}
    ], f"Failed was {ack['Failed']!r}"

    # Only a record still in flight accepts a visibility change: the acknowledged two refuse it.
    vis = kin.update_queue_records_visibility(
        QueueARN=queue_arn,
        Entries=[{"ReceiptHandle": handle[k], "VisibilityTimeoutSeconds": 0}
                 for k in ("first", "second", "kept")],
    )
    assert [e["ReceiptHandle"] for e in vis["Successful"]] == [handle["kept"]], (
        f"visibility change succeeded for {len(vis['Successful'])} handle(s), expected only the kept one"
    )
    refused = {e["ReceiptHandle"]: (e["ErrorCode"], e["ErrorMessage"]) for e in vis["Failed"]}
    expected = ("InvalidArgumentException", _NOT_IN_FLIGHT)
    assert refused == {handle["first"]: expected, handle["second"]: expected}, (
        f"visibility refusals were {sorted(refused.values())!r} for {len(refused)} handle(s)"
    )

    # The kept record returns at once; the acknowledged ones never come back beside it.
    later: list = []
    back = _receive_keys(kin, queue_arn, {"kept"}, _phase_s(ctx), later)
    later.extend(
        kin.receive_queue_records(QueueARN=queue_arn, Limit=10, WaitTimeSeconds=3)["QueueRecords"]
    )
    assert back["kept"]["RecordId"] == recs["kept"]["RecordId"], "the kept record changed RecordId"
    assert back["kept"]["ReceiveCount"] == 2, (
        f"the kept record came back with ReceiveCount {back['kept']['ReceiveCount']!r}, expected 2"
    )
    returned = sorted(r["PartitionKey"] for r in later if r["PartitionKey"] != "kept")
    assert returned == [], f"acknowledged records were delivered again: {returned!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
