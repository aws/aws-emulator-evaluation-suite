"""kds-provisioned-kds-source-stream-round-trips-shards-and-retention."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-provisioned-kds-source-stream-round-trips-shards-and-retention"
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


def _mint_stream(ctx) -> tuple[str, str]:
    """A provisioned, single-shard KDS source stream with a unique name. Returns (name, arn)."""
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-kds-")
    ctx.on_cleanup(lambda: kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True))
    kin.create_stream(StreamName=name, ShardCount=1,
                      StreamModeDetails={"StreamMode": "PROVISIONED"},
                      Tags={"sim2real-check": CHECK})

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


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A one-shard PROVISIONED stream round-trips its shard count, 24-hour retention and stream
    mode through DescribeStreamSummary, reports EncryptionType NONE by default, and exposes
    exactly one OPEN shard through ListShards whose hash-key range spans the whole 128-bit space.
    """
    kin = ctx.client("kinesis")
    stream_name, stream_arn = _mint_stream(ctx)

    summary = kin.describe_stream_summary(StreamName=stream_name)["StreamDescriptionSummary"]
    assert summary["StreamName"] == stream_name, (
        f"DescribeStreamSummary returned {summary['StreamName']!r}, expected {stream_name!r}"
    )
    assert summary["StreamARN"] == stream_arn, (
        f"the summary ARN {summary['StreamARN']!r} disagrees with the create-time ARN {stream_arn!r}"
    )
    assert summary["StreamModeDetails"] == {"StreamMode": "PROVISIONED"}, (
        f"the stream mode came back {summary['StreamModeDetails']!r}"
    )
    assert summary["RetentionPeriodHours"] == 24, (
        f"the default retention came back {summary['RetentionPeriodHours']!r} hours, expected 24"
    )
    assert summary["OpenShardCount"] == 1, (
        f"OpenShardCount is {summary['OpenShardCount']!r} for a one-shard stream"
    )
    assert summary["EncryptionType"] == "NONE", (
        f"the default EncryptionType came back {summary['EncryptionType']!r}"
    )
    assert "KeyId" not in summary, (
        f"no KMS key was requested, so KeyId must stay absent; got {summary.get('KeyId')!r}"
    )

    shards = []
    token = None
    while True:
        page = kin.list_shards(**({"NextToken": token} if token
                                 else {"StreamName": stream_name}))
        shards += page["Shards"]
        token = page.get("NextToken")
        if not token:
            break
    assert len(shards) == 1, (
        f"ListShards reports {len(shards)} shards for a one-shard stream: "
        f"{[s['ShardId'] for s in shards]!r}"
    )
    hash_range = shards[0]["HashKeyRange"]
    assert hash_range["StartingHashKey"] == "0", (
        f"the only shard starts at hash key {hash_range['StartingHashKey']!r}, expected '0'"
    )
    assert hash_range["EndingHashKey"] == str(2 ** 128 - 1), (
        f"the only shard ends at hash key {hash_range['EndingHashKey']!r}; a single shard must "
        f"span the whole key space, {2 ** 128 - 1}"
    )
    assert "EndingSequenceNumber" not in shards[0]["SequenceNumberRange"], (
        f"the shard reports an EndingSequenceNumber "
        f"{shards[0]['SequenceNumberRange'].get('EndingSequenceNumber')!r}, which would make it "
        f"CLOSED; a live one-shard stream has one OPEN shard"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
