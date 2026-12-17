"""acknowledge-queue-records-on-deleted-queue-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "acknowledge-queue-records-on-deleted-queue-rejected"
GROUP = "data-plane"
SERVICES = ["kinesis"]

_NOT_FOUND = "ResourceNotFoundException"
_GONE_MESSAGE = "The specified queue does not exist."
_PAYLOADS = {"order-17": b"first parcel", "order-42": b"second parcel"}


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


def _until(read, what: str, *, budget_s: float = 240.0):
    """Poll ``read()`` until it returns something truthy, backing off from 1 s; raise at the budget."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _queue_status(kin, arn: str) -> str:
    """The queue's status, or the not-found code once it is gone."""
    try:
        return kin.describe_queue(QueueARN=arn)["QueueDescription"]["QueueStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _NOT_FOUND:
            return _NOT_FOUND
        raise


def _delete_queue(kin, arn: str) -> None:
    kin.delete_queue(QueueARN=arn)
    _until(lambda: _queue_status(kin, arn) == _NOT_FOUND, "the queue's deletion")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it answered {result!r}")


def _stream_payloads(kin, name: str) -> list[bytes]:
    """Every record's data in the stream, read from TRIM_HORIZON to the tip of each shard."""
    found: list[bytes] = []
    shards = [s["ShardId"] for p in kin.get_paginator("list_shards").paginate(StreamName=name)
              for s in p["Shards"]]
    for shard in shards:
        it = kin.get_shard_iterator(StreamName=name, ShardId=shard,
                                    ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        for _ in range(20):
            page = kin.get_records(ShardIterator=it, Limit=100)
            found.extend(r["Data"] for r in page["Records"])
            it = page.get("NextShardIterator")
            if not it or (not page["Records"] and page.get("MillisBehindLatest") == 0):
                break
            time.sleep(0.25)
    return found


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A receipt handle a queue issued is acknowledged while the queue lives; acknowledging on a
    queue ARN never created, and on the queue once deleted, is refused with ResourceNotFoundException
    'The specified queue does not exist.', and the stream still holds both records.
    """
    kin = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-behav-kq-ack-")

    kin.create_stream(StreamName=stream, StreamModeDetails={"StreamMode": "ON_DEMAND"},
                      Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda s=stream: kin.delete_stream(StreamName=s, EnforceConsumerDeletion=True),
        _NOT_FOUND))
    kin.get_waiter("stream_exists").wait(StreamName=stream,
                                         WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    stream_arn = kin.describe_stream_summary(StreamName=stream)[
        "StreamDescriptionSummary"]["StreamARN"]

    queue = kin.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-kq-"),
        StreamConfigurationList=[{"StreamARN": stream_arn,
                                  "StartingPosition": {"Type": "TRIM_HORIZON"}}],
        QueueAttributes={"VisibilityTimeoutSeconds": 600},
        Tags={"sim2real": CHECK},
    )["QueueDescription"]
    queue_arn = queue["QueueARN"]
    arn_shape = rf"^arn:aws:kinesis:{re.escape(ctx.region)}:{ctx.account}:queue/\S+$"
    assert isinstance(queue_arn, str) and re.fullmatch(arn_shape, queue_arn), (
        f"CreateQueue answered a QueueARN ({type(queue_arn).__name__}, length "
        f"{len(str(queue_arn))}) that is not arn:aws:kinesis:<region>:<account>:queue/<id> "
        "for this Region and account"
    )
    ctx.on_cleanup(_teardown(lambda a=queue_arn: _delete_queue(kin, a), _NOT_FOUND))
    _until(lambda: _queue_status(kin, queue_arn) == "ACTIVE", "the queue becoming ACTIVE")

    put = kin.put_records(StreamName=stream, Records=[
        {"PartitionKey": key, "Data": data} for key, data in _PAYLOADS.items()])
    assert put["FailedRecordCount"] == 0, f"the two puts were not all accepted: {put['Records']!r}"

    handles: dict[str, str] = {}

    def _receive_all() -> bool:
        got = kin.receive_queue_records(QueueARN=queue_arn, Limit=10, WaitTimeSeconds=5)
        for rec in got["QueueRecords"]:
            handle = rec["ReceiptHandle"]
            assert isinstance(handle, str) and 1 <= len(handle) <= 1024, (
                f"a delivered record carried a ReceiptHandle of type {type(handle).__name__}, "
                f"length {len(str(handle))}; expected a string of 1 to 1024 characters"
            )
            handles[rec["PartitionKey"]] = handle
        return set(handles) == set(_PAYLOADS)

    _until(_receive_all, "receiving both records from the queue")
    first, second = handles["order-17"], handles["order-42"]

    acked = kin.acknowledge_queue_records(QueueARN=queue_arn, Entries=[{"ReceiptHandle": first}])
    assert acked["Failed"] == [] and [e["ReceiptHandle"] for e in acked["Successful"]] == [first], (
        f"acknowledging a handle the live queue issued answered Successful={acked['Successful']!r} "
        f"Failed={acked['Failed']!r}; expected that one handle in Successful"
    )

    absent_arn = f"{queue_arn.rsplit('/', 1)[0]}/{ctx.unique_name('sim2real-q')}"
    got = _refusal(lambda: kin.acknowledge_queue_records(
        QueueARN=absent_arn, Entries=[{"ReceiptHandle": second}]))
    assert got == (_NOT_FOUND, _GONE_MESSAGE), (
        f"acknowledging on a queue ARN never created answered {got!r}, "
        f"expected {(_NOT_FOUND, _GONE_MESSAGE)!r}"
    )

    kin.delete_queue(QueueARN=queue_arn)
    _until(lambda: _queue_status(kin, queue_arn) == _NOT_FOUND, "the queue's deletion")

    answers: list = []

    def _ack_refused():
        try:
            answers.append(kin.acknowledge_queue_records(
                QueueARN=queue_arn, Entries=[{"ReceiptHandle": second}]))
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if len(answers) >= 25:
            raise AssertionError(
                f"25 acknowledgements on the deleted queue were all answered, the last "
                f"Successful={answers[-1]['Successful']!r} Failed={answers[-1]['Failed']!r}")
        return None

    got = _until(_ack_refused, "acknowledgement on the deleted queue being refused")
    assert got == (_NOT_FOUND, _GONE_MESSAGE), (
        f"acknowledging a handle of the deleted queue answered {got!r}, "
        f"expected {(_NOT_FOUND, _GONE_MESSAGE)!r}"
    )

    def _both_stored():
        data = _stream_payloads(kin, stream)
        return data if set(_PAYLOADS.values()) <= set(data) else None

    stored = _until(_both_stored, "both records being read back from the stream")
    assert sorted(stored) == sorted(_PAYLOADS.values()), (
        f"the stream holds {sorted(stored)!r}; expected exactly {sorted(_PAYLOADS.values())!r}, "
        "untouched by the queue's acknowledgements"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
