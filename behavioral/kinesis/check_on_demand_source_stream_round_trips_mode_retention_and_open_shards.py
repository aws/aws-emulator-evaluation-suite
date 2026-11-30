"""on-demand-source-stream-round-trips-mode-retention-and-open-shards."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "on-demand-source-stream-round-trips-mode-retention-and-open-shards"
GROUP = "environment-fidelity"
SERVICES = ["kinesis"]

#: Bound on a new stream reaching ACTIVE.
_ACTIVE_DEADLINE_S = 120


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stream created with only ON_DEMAND mode describes its defaults: 24 h retention, no
    encryption, and open shards that ListShards agrees on and that span the hash key space."""
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-scn-flk-src-")
    kin.create_stream(StreamName=name, StreamModeDetails={"StreamMode": "ON_DEMAND"})
    ctx.on_cleanup(lambda: ctx.client("kinesis").delete_stream(
        StreamName=name, EnforceConsumerDeletion=True))

    summary = _await_stream(kin, name, _ACTIVE_DEADLINE_S)

    mode = (summary.get("StreamModeDetails") or {}).get("StreamMode")
    assert mode == "ON_DEMAND", f"declared ON_DEMAND, the stream describes mode {mode!r}"
    assert summary["RetentionPeriodHours"] == 24, (
        f"an omitted retention must default to 24 h, got {summary['RetentionPeriodHours']!r}"
    )
    assert summary.get("EncryptionType") == "NONE", (
        f"an omitted encryption must describe as 'NONE', got {summary.get('EncryptionType')!r}"
    )
    assert "KeyId" not in summary, f"an unencrypted stream describes a KeyId {summary['KeyId']!r}"
    open_shards = summary["OpenShardCount"]
    assert isinstance(open_shards, int) and open_shards >= 1, (
        f"an active on-demand stream must have at least one open shard, it reports {open_shards!r}"
    )

    shards = []
    kwargs = {"StreamName": name}
    while True:
        page = kin.list_shards(**kwargs)
        shards.extend(page["Shards"])
        if not page.get("NextToken"):
            break
        kwargs = {"NextToken": page["NextToken"]}
    assert len(shards) == open_shards, (
        f"DescribeStreamSummary reports {open_shards} open shards, ListShards lists "
        f"{len(shards)}: {[s['ShardId'] for s in shards]!r}"
    )
    # The shards partition the whole 128-bit hash key space with no gap and no overlap.
    ranges = sorted((int(s["HashKeyRange"]["StartingHashKey"]),
                     int(s["HashKeyRange"]["EndingHashKey"])) for s in shards)
    assert ranges[0][0] == 0 and ranges[-1][1] == 2**128 - 1, (
        f"the open shards do not span the hash key space: {ranges!r}"
    )
    gaps = [(a, b) for a, b in zip(ranges, ranges[1:]) if a[1] + 1 != b[0]]
    assert gaps == [], f"the open shards' hash key ranges have gaps or overlaps: {gaps!r}"


def _await_stream(kin, name: str, timeout_s: float) -> dict:
    """Poll every view this check reads, together, until all agree the stream is usable.

    DescribeStreamSummary can report ACTIVE while ListShards still answers ResourceInUseException."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        last = None
        try:
            summary = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
            last = summary["StreamStatus"]
            if last == "ACTIVE":
                kin.list_shards(StreamName=name)
                kin.describe_stream(StreamName=name, Limit=1)
                return summary
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ResourceInUseException",
                                                     "ResourceNotFoundException"):
                raise
            last = exc.response["Error"]["Code"]
        if time.monotonic() >= deadline:
            raise AssertionError(f"stream {name} not usable within {timeout_s}s; last: {last!r}")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
