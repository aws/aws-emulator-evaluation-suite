"""kds-kinesis-put-records-rejects-a-stream-that-does-not-exist."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-kinesis-put-records-rejects-a-stream-that-does-not-exist"
GROUP = "kds-source-stream"
SERVICES = ["kinesis"]


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises AssertionError if the call succeeds instead."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _mint_stream(ctx) -> tuple[str, str]:
    """The provisioned KDS source stream.

    Returns (name, arn). The name is tokenised, because a
    stream name is region-global in one account.
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-kds-")
    ctx.on_cleanup(lambda: kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True))
    kin.create_stream(StreamName=name, ShardCount=1,
                      StreamModeDetails={"StreamMode": "PROVISIONED"},
                      Tags={"sim2real": CHECK})

    def _views() -> tuple[str, str]:
        """(StreamStatus, the code list_shards raises by NAME, or "ok")."""
        status = kin.describe_stream_summary(
            StreamName=name)["StreamDescriptionSummary"]["StreamStatus"]
        try:
            kin.list_shards(StreamName=name)
        except ClientError as exc:
            return status, exc.response["Error"]["Code"]
        return status, "ok"

    # Two eventually-consistent VIEWS of one state, polled TOGETHER in one predicate. Measured:
    # `list_shards(StreamName=...)` raises ResourceInUseException for a moment AFTER
    # DescribeStreamSummary already reports ACTIVE (3 of 3 trials), and one PutRecords by name
    # raised ResourceNotFoundException in the same window. A check that reads the shard list
    # straight after the status flips then fails for a reason that has nothing to do with fidelity.
    _poll(_views, lambda got: got == ("ACTIVE", "ok"),
          timeout_s=180.0, interval_s=3.0,
          description=f"kinesis stream {name} is ACTIVE and resolves by name on the data plane")
    return name, kin.describe_stream_summary(
        StreamName=name)["StreamDescriptionSummary"]["StreamARN"]


@tags("axis:rejection", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutRecords against a stream name that does not exist raises ResourceNotFoundException with
    the exact account-qualified message, as a whole-request failure rather than the per-record
    Errors envelope PutRecords uses for partial failures."""
    kin = ctx.client("kinesis")
    stream_name, _stream_arn = _mint_stream(ctx)
    batch = [{"Data": json.dumps({"id": f"r{i}"}).encode() + b"\n", "PartitionKey": f"k{i}"}
             for i in range(2)]

    # Positive control.
    accepted = kin.put_records(StreamName=stream_name, Records=[dict(r) for r in batch])
    assert accepted["FailedRecordCount"] == 0, (
        f"the control batch reported FailedRecordCount {accepted['FailedRecordCount']!r}: "
        f"{accepted['Records']!r}"
    )
    assert [bool(r.get("SequenceNumber")) for r in accepted["Records"]] == [True, True], (
        f"the control batch came back without sequence numbers: {accepted['Records']!r}"
    )
    assert all("ErrorCode" not in r for r in accepted["Records"]), (
        f"the control batch carries per-record errors: {accepted['Records']!r}"
    )

    # Break exactly one thing: the stream name.
    missing = ctx.unique_name("sim2real-kds-absent-")
    expected_message = f"Stream {missing} under account {ctx.account} not found."
    code, message = _error(lambda: kin.put_records(StreamName=missing,
                                                   Records=[dict(r) for r in batch]))
    assert code == "ResourceNotFoundException", (
        f"PutRecords into the absent stream {missing!r} raised {code!r}, expected "
        f"ResourceNotFoundException — and it must RAISE rather than report the two records as "
        f"per-record failures"
    )
    assert message == expected_message, (
        f"PutRecords into the absent stream {missing!r} raised message {message!r}, expected "
        f"{expected_message!r}"
    )
    describe_code, describe_message = _error(
        lambda: kin.describe_stream_summary(StreamName=missing))
    assert describe_code == "ResourceNotFoundException", (
        f"DescribeStreamSummary on {missing!r} raised {describe_code!r} — the rejected PutRecords "
        f"created the stream implicitly"
    )
    assert describe_message == expected_message, (
        f"DescribeStreamSummary on {missing!r} raised message {describe_message!r}, expected "
        f"{expected_message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
