"""dead-letter-visibility-timeout-over-43200-or-past-the-in-flight-total-rejected-for-an-issued-handle."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dead-letter-visibility-timeout-over-43200-or-past-the-in-flight-total-rejected-for-an-issued-handle"
GROUP = "validation"
SERVICES = ["kinesis"]

_MAX_TIMEOUT_S = 43200
# Under the cap even with the 900 s the record was already hidden for.
_WITHIN_TOTAL_S = 42000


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


def _until_stream_active(kin, name: str, budget_s: float = 240.0) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        summary = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary["StreamARN"]
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {name!r} is {summary['StreamStatus']!r} after {budget_s}s")
        time.sleep(2)


def _drop_stream(kin, name: str, budget_s: float = 240.0) -> None:
    try:
        kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            kin.describe_stream_summary(StreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name!r} still describable {budget_s}s after DeleteStream")


def _until_queue_active(kin, arn: str, budget_s: float = 240.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        queue = kin.describe_queue(QueueARN=arn)["QueueDescription"]
        if queue["QueueStatus"] == "ACTIVE":
            return queue
        if time.monotonic() > deadline:
            raise AssertionError(f"queue is {queue['QueueStatus']!r} after {budget_s}s")
        time.sleep(2)


def _drop_queue(kin, arn: str, budget_s: float = 240.0) -> None:
    """DeleteQueue, then wait until DescribeQueue no longer finds it, so the stream can go."""
    try:
        kin.delete_queue(QueueARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            kin.describe_queue(QueueARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"queue still describable {budget_s}s after DeleteQueue")


def _first_record(receive, arn: str, data: bytes, budget_s: float, live=None, **extra) -> dict:
    """The record carrying ``data`` from receive calls bounded by ``budget_s`` and 20 attempts.

    ``live``, when given, is a live-path receive run each round; it must never return the record.
    """
    deadline = time.monotonic() + budget_s
    for _ in range(20):
        for record in receive(QueueARN=arn, Limit=10, WaitTimeSeconds=10, **extra)["QueueRecords"]:
            if record["Data"] == data:
                return record
        if live is not None:
            seen = [r for r in live(QueueARN=arn, Limit=10, WaitTimeSeconds=1)["QueueRecords"]
                    if r["Data"] == data]
            assert seen == [], f"the live path delivered the record past MaxReceiveCount 1: {seen!r}"
        if time.monotonic() > deadline:
            break
    raise AssertionError(f"no receive call in {budget_s}s returned the record written to the stream")


def _entry_failure(kin, arn: str, handle: str, timeout_s: int) -> tuple:
    """(code, message) of the one failed entry of a one-entry update that must not succeed."""
    answer = kin.update_dead_letter_queue_records_visibility(
        QueueARN=arn, Entries=[{"ReceiptHandle": handle, "VisibilityTimeoutSeconds": timeout_s}],
    )
    assert answer["Successful"] == [], f"a {timeout_s}s timeout succeeded for {len(answer['Successful'])} entries"
    failed = answer["Failed"]
    assert len(failed) == 1, f"a {timeout_s}s timeout reported {len(failed)} failed entries, not 1"
    assert failed[0]["ReceiptHandle"] == handle, f"the {timeout_s}s failure names another receipt handle"
    return failed[0]["ErrorCode"], failed[0]["ErrorMessage"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A dead-letter visibility timeout over 43200 s, or one taking the record's total past 43200 s,
    fails its entry inside a 200; 42000 and then 0 succeed, and the 0 makes it receivable again.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/queues-dead-letter-records.html
    Reference: https://docs.aws.amazon.com/streams/latest/dev/queues-quotas.html
    """
    kin = ctx.client("kinesis")

    stream = ctx.unique_name("sim2real-behav-kdlv-")
    kin.create_stream(StreamName=stream, StreamModeDetails={"StreamMode": "ON_DEMAND"},
                      Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda s=stream: _drop_stream(kin, s))
    stream_arn = _until_stream_active(kin, stream)

    created = kin.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-kdlv-q-"),
        StreamConfigurationList=[{"StreamARN": stream_arn, "StartingPosition": {"Type": "TRIM_HORIZON"}}],
        QueueAttributes={"DeadLetterConfiguration": {"TargetType": "BUILT_IN", "MaxReceiveCount": 1}},
        Tags={"sim2real": CHECK},
    )["QueueDescription"]
    queue_arn = created["QueueARN"]
    ctx.on_cleanup(_teardown(lambda a=queue_arn: _drop_queue(kin, a), "ResourceNotFoundException"))
    _until_queue_active(kin, queue_arn)

    data = f"dead-letter-visibility {ctx.unique_name('rec-')}".encode()
    kin.put_record(StreamARN=stream_arn, PartitionKey="dlv", Data=data)
    # One unacknowledged receive spends the record's single allowed receive.
    _first_record(kin.receive_queue_records, queue_arn, data, 150.0, VisibilityTimeoutSeconds=5)
    held = _first_record(kin.receive_dead_letter_queue_records, queue_arn, data, 150.0,
                         live=kin.receive_queue_records, VisibilityTimeoutSeconds=900)
    handle = held["ReceiptHandle"]

    range_msg = (
        f"Value {_MAX_TIMEOUT_S + 1} for parameter VisibilityTimeoutSeconds is invalid. Reason: "
        f"VisibilityTimeoutSeconds must be an integer between 0 and {_MAX_TIMEOUT_S}."
    )
    # The cap covers the record's whole time in flight, so the bare maximum is over it already.
    total_msg = (
        "Value 43200 for parameter VisibilityTimeoutSeconds is invalid. Reason: Total "
        f"VisibilityTimeoutSeconds for the record is beyond the limit [{_MAX_TIMEOUT_S} seconds]."
    )
    code, message = _entry_failure(kin, queue_arn, handle, _MAX_TIMEOUT_S + 1)
    assert (code, message) == ("InvalidArgumentException", range_msg), (
        f"a {_MAX_TIMEOUT_S + 1}s timeout on the issued handle failed as {code!r} {message!r}"
    )
    code, message = _entry_failure(kin, queue_arn, handle, _MAX_TIMEOUT_S)
    assert (code, message) == ("InvalidArgumentException", total_msg), (
        f"a {_MAX_TIMEOUT_S}s timeout on the in-flight record failed as {code!r} {message!r}"
    )

    for timeout_s in (_WITHIN_TOTAL_S, 0):
        answer = kin.update_dead_letter_queue_records_visibility(
            QueueARN=queue_arn, Entries=[{"ReceiptHandle": handle, "VisibilityTimeoutSeconds": timeout_s}],
        )
        failures = [(f["ErrorCode"], f["ErrorMessage"]) for f in answer["Failed"]]
        assert failures == [], f"a timeout of {timeout_s}s failed per entry: {failures!r}"
        assert answer["Successful"] == [{"ReceiptHandle": handle}], (
            f"a timeout of {timeout_s}s reported {len(answer['Successful'])} Successful entries, "
            "not exactly the issued handle"
        )

    again = _first_record(kin.receive_dead_letter_queue_records, queue_arn, data, 60.0)
    assert again["RecordId"] == held["RecordId"], (
        f"the dead-letter record came back as id {again['RecordId']!r}, not {held['RecordId']!r}"
    )
    assert again["ReceiptHandle"] != handle, "the second dead-letter receive reused the first handle"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
