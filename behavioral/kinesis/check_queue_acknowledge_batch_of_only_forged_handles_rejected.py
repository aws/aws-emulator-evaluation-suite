"""queue-acknowledge-batch-of-only-forged-handles-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-acknowledge-batch-of-only-forged-handles-rejected"
GROUP = "queues"
SERVICES = ["kinesis"]

# A queue on a new stream can take about a minute to deliver its first records.
_DELIVERY_WAIT_S = 300

_FORGED = ("Zm9yZ2VkLW9uZQ==", "Zm9yZ2VkLXR3bw==")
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
    """A batch of only forged handles still answers 200, every entry in Failed with its reason and
    Successful empty; the record in flight is untouched and acknowledges afterwards.
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-behav-kq-ackall-")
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

    kin.put_record(StreamARN=stream_arn, PartitionKey="held", Data=b"record held in flight")
    seen: list = []
    first = _receive_keys(kin, queue_arn, {"held"}, _phase_s(ctx), seen)["held"]

    ack = kin.acknowledge_queue_records(
        QueueARN=queue_arn, Entries=[{"ReceiptHandle": h} for h in _FORGED]
    )
    assert ack["Successful"] == [], f"Successful held {len(ack['Successful'])} entry(ies), expected none"
    failed = {e["ReceiptHandle"]: (e["ErrorCode"], e["ErrorMessage"]) for e in ack["Failed"]}
    reason = ("InvalidArgumentException", _INVALID_HANDLE)
    assert len(ack["Failed"]) == 2 and failed == {h: reason for h in _FORGED}, (
        f"Failed was {ack['Failed']!r}"
    )

    # The refused batch acknowledged nothing: the held record is still in flight and returns.
    vis = kin.update_queue_records_visibility(
        QueueARN=queue_arn,
        Entries=[{"ReceiptHandle": first["ReceiptHandle"], "VisibilityTimeoutSeconds": 0}],
    )
    assert vis["Failed"] == [], f"the held record refused a visibility change: {vis['Failed']!r}"
    again = _receive_keys(kin, queue_arn, {"held"}, _phase_s(ctx), seen)["held"]
    assert again["RecordId"] == first["RecordId"], "the held record came back with a new RecordId"
    assert again["Data"] == b"record held in flight", f"the held record carried {again['Data']!r}"

    ok = kin.acknowledge_queue_records(
        QueueARN=queue_arn, Entries=[{"ReceiptHandle": again["ReceiptHandle"]}]
    )
    assert ok["Failed"] == [], f"acknowledging the live handle failed: {ok['Failed']!r}"
    assert [e["ReceiptHandle"] for e in ok["Successful"]] == [again["ReceiptHandle"]], (
        f"Successful held {len(ok['Successful'])} handle(s), expected the live one"
    )
    gone = kin.update_queue_records_visibility(
        QueueARN=queue_arn,
        Entries=[{"ReceiptHandle": again["ReceiptHandle"], "VisibilityTimeoutSeconds": 0}],
    )
    assert gone["Successful"] == [] and [
        (e["ErrorCode"], e["ErrorMessage"]) for e in gone["Failed"]
    ] == [("InvalidArgumentException", _NOT_IN_FLIGHT)], (
        f"after acknowledgement the visibility change answered {gone['Failed']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
