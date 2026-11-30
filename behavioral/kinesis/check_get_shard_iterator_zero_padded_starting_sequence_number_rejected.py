"""get-shard-iterator-zero-padded-starting-sequence-number-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-shard-iterator-zero-padded-starting-sequence-number-rejected"
GROUP = "iterators"
SERVICES = ["kinesis"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone(kinesis, name: str) -> None:
    """Delete the stream and wait until DescribeStreamSummary no longer finds it."""
    try:
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _first_record(kinesis, iterator: str):
    """Follow ``iterator`` until a batch carries a record, or the shard tip is reached empty."""
    for _ in range(20):
        page = kinesis.get_records(ShardIterator=iterator, Limit=10)
        if page["Records"]:
            return page["Records"][0]
        if page.get("MillisBehindLatest", 0) == 0 and not page.get("NextShardIterator"):
            break
        iterator = page["NextShardIterator"]
        time.sleep(1)
    raise AssertionError("no record became readable from the iterator")


def _once_visible(call):
    """Run ``call``, retrying the not-found a just-ACTIVE stream may still answer on its write path."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
        time.sleep(0.25 * 2 ** attempt)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A StartingSequenceNumber with a leading zero names no record and is refused by its pattern,
    while the same number without the pad positions AT and AFTER iterators on the stored record.
    """
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-kin-seqpad-")
    kinesis.create_stream(
        StreamName=name, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _gone(kinesis, n))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    shard = kinesis.describe_stream(StreamName=name)["StreamDescription"]["Shards"][0]["ShardId"]

    first = _once_visible(lambda: kinesis.put_record(StreamName=name, Data=b"alpha", PartitionKey="p"))
    second = kinesis.put_record(StreamName=name, Data=b"bravo", PartitionKey="p")
    seq = first["SequenceNumber"]

    at_it = kinesis.get_shard_iterator(
        StreamName=name, ShardId=shard, ShardIteratorType="AT_SEQUENCE_NUMBER",
        StartingSequenceNumber=seq,
    )["ShardIterator"]
    at_rec = _first_record(kinesis, at_it)
    assert (bytes(at_rec["Data"]), at_rec["SequenceNumber"]) == (b"alpha", seq), (
        f"AT_SEQUENCE_NUMBER started at {bytes(at_rec['Data'])!r}, expected the first record"
    )
    after_it = kinesis.get_shard_iterator(
        StreamName=name, ShardId=shard, ShardIteratorType="AFTER_SEQUENCE_NUMBER",
        StartingSequenceNumber=seq,
    )["ShardIterator"]
    after_rec = _first_record(kinesis, after_it)
    assert after_rec["SequenceNumber"] == second["SequenceNumber"], (
        f"AFTER_SEQUENCE_NUMBER started at {bytes(after_rec['Data'])!r}, expected the second record"
    )

    padded = "0" + seq
    got = _refusal(lambda: kinesis.get_shard_iterator(
        StreamName=name, ShardId=shard, ShardIteratorType="AT_SEQUENCE_NUMBER",
        StartingSequenceNumber=padded,
    ))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{padded}' at 'startingSequenceNumber' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: ^(0|([1-9]\\d{0,128}))$",
    )
    assert got == expected, f"a zero-padded sequence number answered {got!r}, expected {expected!r}"

    again = kinesis.get_shard_iterator(
        StreamName=name, ShardId=shard, ShardIteratorType="AT_SEQUENCE_NUMBER",
        StartingSequenceNumber=seq,
    )["ShardIterator"]
    again_rec = _first_record(kinesis, again)
    assert again_rec["SequenceNumber"] == seq, (
        "after the refusal the unpadded number no longer positioned on the first record"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
