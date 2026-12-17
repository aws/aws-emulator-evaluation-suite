"""queue-receipt-handle-from-sibling-queue-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-receipt-handle-from-sibling-queue-rejected"
GROUP = "data-plane"
SERVICES = ["kinesis"]

_NOT_FOUND = "ResourceNotFoundException"
_KEY = "parcel-7"
_DATA = b"one record, two queues"
_RECORD_ID = re.compile(r"[a-z0-9]{1,64}")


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


def _until(read, what: str, *, budget_s: float = 180.0):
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


def _make_queue(ctx, kin, stream_arn: str) -> str:
    """A TRIM_HORIZON queue on the stream with a long visibility timeout, ACTIVE, deleted at the end."""
    shape = rf"^arn:aws:kinesis:{re.escape(ctx.region)}:{ctx.account}:queue/\S+$"
    arn = kin.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-kq-"),
        StreamConfigurationList=[{"StreamARN": stream_arn,
                                  "StartingPosition": {"Type": "TRIM_HORIZON"}}],
        QueueAttributes={"VisibilityTimeoutSeconds": 900},
        Tags={"sim2real": CHECK},
    )["QueueDescription"]["QueueARN"]
    assert isinstance(arn, str) and re.fullmatch(shape, arn), (
        f"CreateQueue answered a QueueARN ({type(arn).__name__}, length {len(str(arn))}) that is "
        "not arn:aws:kinesis:<region>:<account>:queue/<id> for this Region and account"
    )
    ctx.on_cleanup(_teardown(lambda a=arn: _delete_queue(kin, a), _NOT_FOUND))
    _until(lambda: _queue_status(kin, arn) == "ACTIVE", "the queue becoming ACTIVE")
    return arn


def _receive_one(kin, arn: str) -> dict:
    """The one record the queue delivers, polled until it arrives."""
    def _read():
        got = kin.receive_queue_records(QueueARN=arn, Limit=10, WaitTimeSeconds=5)["QueueRecords"]
        assert len(got) <= 1, f"a queue over one stored record delivered {len(got)}: {got!r}"
        if not got:
            return None
        rec = got[0]
        assert isinstance(rec["RecordId"], str) and _RECORD_ID.fullmatch(rec["RecordId"]), (
            f"the delivery's RecordId {rec['RecordId']!r} is not 1 to 64 lowercase letters or digits"
        )
        handle = rec["ReceiptHandle"]
        assert isinstance(handle, str) and 1 <= len(handle) <= 1024, (
            f"the delivery's ReceiptHandle ({type(handle).__name__}, length {len(str(handle))}) is "
            "not a string of 1 to 1024 characters"
        )
        return rec

    return _until(_read, "the queue delivering the record")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Two queues on one stream each deliver the record's data under the same RecordId; a receipt
    handle acknowledges only on the queue that issued it: offered to the sibling queue it lands in
    Failed, and the sibling still holds its own in-flight delivery.
    """
    kin = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-behav-kq-sib-")
    kin.create_stream(StreamName=stream, StreamModeDetails={"StreamMode": "ON_DEMAND"},
                      Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda s=stream: kin.delete_stream(StreamName=s, EnforceConsumerDeletion=True),
        _NOT_FOUND))
    kin.get_waiter("stream_exists").wait(StreamName=stream,
                                         WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    stream_arn = kin.describe_stream_summary(StreamName=stream)[
        "StreamDescriptionSummary"]["StreamARN"]

    issuer = _make_queue(ctx, kin, stream_arn)
    sibling = _make_queue(ctx, kin, stream_arn)

    put = kin.put_record(StreamName=stream, PartitionKey=_KEY, Data=_DATA)
    assert isinstance(put["SequenceNumber"], str) and put["SequenceNumber"].isdigit(), (
        f"the put answered SequenceNumber {put['SequenceNumber']!r}; expected a string of digits"
    )

    from_issuer = _receive_one(kin, issuer)
    from_sibling = _receive_one(kin, sibling)
    assert (from_issuer["Data"], from_sibling["Data"]) == (_DATA, _DATA), (
        f"the two queues delivered {from_issuer['Data']!r} and {from_sibling['Data']!r}, "
        f"expected {_DATA!r} from each"
    )
    assert from_issuer["RecordId"] == from_sibling["RecordId"], (
        f"one stream record carried RecordId {from_issuer['RecordId']!r} on one queue and "
        f"{from_sibling['RecordId']!r} on the other; it is documented to be the same in every queue"
    )
    foreign = from_issuer["ReceiptHandle"]

    crossed = kin.acknowledge_queue_records(QueueARN=sibling, Entries=[{"ReceiptHandle": foreign}])
    assert crossed["Successful"] == [] and [(f["ReceiptHandle"], f["ErrorCode"], f["ErrorMessage"])
                                            for f in crossed["Failed"]] == [
        (foreign, "InvalidArgumentException", "The receipt handle is not valid.")], (
        f"acknowledging the issuer's handle on the sibling queue answered "
        f"Successful={crossed['Successful']!r} Failed={crossed['Failed']!r}; expected that handle "
        "in Failed as InvalidArgumentException 'The receipt handle is not valid.'"
    )

    own = kin.acknowledge_queue_records(
        QueueARN=sibling, Entries=[{"ReceiptHandle": from_sibling["ReceiptHandle"]}])
    assert own["Failed"] == [] and [e["ReceiptHandle"] for e in own["Successful"]] == [
        from_sibling["ReceiptHandle"]], (
        f"the sibling's own handle answered Successful={own['Successful']!r} "
        f"Failed={own['Failed']!r}; the refused handle must not have consumed its delivery"
    )

    mine = kin.acknowledge_queue_records(QueueARN=issuer, Entries=[{"ReceiptHandle": foreign}])
    assert mine["Failed"] == [] and [e["ReceiptHandle"] for e in mine["Successful"]] == [foreign], (
        f"the issuer acknowledging its own handle answered Successful={mine['Successful']!r} "
        f"Failed={mine['Failed']!r}; expected it in Successful"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
