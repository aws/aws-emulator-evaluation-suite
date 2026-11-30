"""stale-shard-iterator-and-sequence-number-refused-after-stream-name-reused."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stale-shard-iterator-and-sequence-number-refused-after-stream-name-reused"
GROUP = "data-plane"
SERVICES = ["kinesis"]

SHARD = "shardId-000000000000"


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; an answer instead fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but it answered {answer!r}")


def _templated(message, values):
    """``message`` with each run-made value replaced by its ``<label>``, so fixed wording compares exactly."""
    for label, value in values:
        message = message.replace(value, f"<{label}>")
    return message


def _refused_once_gone(ctx, call):
    """(code, message) of the first refusal of ``call``; a just-deleted stream may still be served."""
    deadline = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 90.0) - 60))
    for attempt in range(10):
        try:
            answer = call()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            break
        time.sleep(min(2 ** attempt, 8))
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the deleted stream's iterator kept answering {answer!r}")


def _await_status(kin, ctx, name, want):
    """Poll DescribeStreamSummary until the stream is ``want`` (or gone, for want=None)."""
    deadline = time.monotonic() + max(30.0, min(180.0, (ctx.time_left() or 180.0) - 60))
    seen = None
    while time.monotonic() < deadline:
        try:
            seen = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            seen = None
        if seen == want:
            return
        time.sleep(2)
    raise AssertionError(f"stream status stayed {seen!r}, expected {want!r}")


def _drop(kin, ctx, name):
    """Delete the stream if it exists and wait until it is gone."""
    try:
        kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _await_status(kin, ctx, name, None)


def _make_stream(kin, name):
    kin.create_stream(
        StreamName=name, ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK},
    )


def _put_when_served(kin, ctx, name, data):
    """PutRecord once the stream's data plane serves the name; a newly ACTIVE stream may lag."""
    deadline = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 90.0) - 60))
    for attempt in range(10):
        try:
            return kin.put_record(StreamName=name, Data=data, PartitionKey="k")["SequenceNumber"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > deadline:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("PutRecord kept answering ResourceNotFoundException for the ACTIVE stream")


def _drain(kin, ctx, iterator):
    """Every record data blob readable from ``iterator`` up to the shard's tip."""
    out = []
    deadline = time.monotonic() + max(20.0, min(60.0, (ctx.time_left() or 60.0) - 60))
    while iterator and time.monotonic() < deadline:
        page = kin.get_records(ShardIterator=iterator, Limit=100)
        out.extend(r["Data"] for r in page["Records"])
        iterator = page.get("NextShardIterator")
        if not page["Records"] and page.get("MillisBehindLatest") == 0:
            return out
        time.sleep(1)
    raise AssertionError(f"the shard read did not reach its tip; read {out!r}")


def _await_data(kin, ctx, name, want):
    """Poll a TRIM_HORIZON read of the stream's only shard until it returns ``want``.

    A newly ACTIVE stream's shard may briefly read as not found, so that answer is waited through.
    """
    deadline = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 90.0) - 60))
    got = None
    while time.monotonic() < deadline:
        try:
            it = kin.get_shard_iterator(StreamName=name, ShardId=SHARD, ShardIteratorType="TRIM_HORIZON")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        else:
            got = _drain(kin, ctx, it["ShardIterator"])
            if got == want:
                return
        time.sleep(2)
    raise AssertionError(f"the shard holds {got!r}, expected {want!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A shard iterator and a sequence number of a deleted stream are refused once a new stream takes
    its name, while the new stream's own sequence number and iterator read only its own record.
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-reuse-")

    _make_stream(kin, name)
    ctx.on_cleanup(lambda: _drop(kin, ctx, name))
    _await_status(kin, ctx, name, "ACTIVE")

    old_data = b"first-incarnation"
    old_seq = _put_when_served(kin, ctx, name, old_data)
    _await_data(kin, ctx, name, [old_data])
    stale = kin.get_shard_iterator(
        StreamName=name, ShardId=SHARD, ShardIteratorType="AT_SEQUENCE_NUMBER",
        StartingSequenceNumber=old_seq,
    )["ShardIterator"]
    first = kin.get_records(ShardIterator=stale, Limit=10)["Records"]
    assert [r["Data"] for r in first] == [old_data], f"the live iterator read {first!r}"

    kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    _await_status(kin, ctx, name, None)
    observed = {
        "deleted-iterator": _refused_once_gone(ctx, lambda: kin.get_records(ShardIterator=stale, Limit=10)),
    }

    _make_stream(kin, name)
    ctx.on_cleanup(lambda: _drop(kin, ctx, name))
    _await_status(kin, ctx, name, "ACTIVE")
    new_data = b"second-incarnation"
    new_seq = _put_when_served(kin, ctx, name, new_data)
    assert new_seq != old_seq, "the new stream reused the deleted stream's sequence number"
    _await_data(kin, ctx, name, [new_data])

    observed["reused-name-iterator"] = _refused(lambda: kin.get_records(ShardIterator=stale, Limit=10))
    observed["reused-name-sequence"] = _refused(lambda: kin.get_shard_iterator(
        StreamName=name, ShardId=SHARD, ShardIteratorType="AT_SEQUENCE_NUMBER",
        StartingSequenceNumber=old_seq,
    ))
    run_values = [("sequence number", old_seq), ("stream", name), ("account", ctx.account)]
    observed = {k: (code, _templated(msg, run_values)) for k, (code, msg) in observed.items()}
    where = f"on shard {SHARD} in stream <stream> under account <account>"
    foreign = "is invalid because it did not come from this stream."
    expected = {
        "deleted-iterator": (
            "ResourceNotFoundException",
            f"Shard {SHARD} in stream <stream> under account <account> does not exist",
        ),
        "reused-name-iterator": (
            "InvalidArgumentException",
            f"StartingSequenceNumber used in GetRecords {where} {foreign}",
        ),
        "reused-name-sequence": (
            "InvalidArgumentException",
            f"StartingSequenceNumber <sequence number> used in GetShardIterator {where} {foreign}",
        ),
    }
    assert observed == expected, f"refusals were {observed!r}"

    fresh = kin.get_shard_iterator(
        StreamName=name, ShardId=SHARD, ShardIteratorType="AT_SEQUENCE_NUMBER",
        StartingSequenceNumber=new_seq,
    )["ShardIterator"]
    got = [r["Data"] for r in kin.get_records(ShardIterator=fresh, Limit=10)["Records"]]
    assert got == [new_data], f"the new stream's own sequence number read {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
