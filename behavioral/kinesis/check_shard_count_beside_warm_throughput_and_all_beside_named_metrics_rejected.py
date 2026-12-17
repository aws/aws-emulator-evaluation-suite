"""shard-count-beside-warm-throughput-and-all-beside-named-metrics-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "shard-count-beside-warm-throughput-and-all-beside-named-metrics-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]

_ARN = r"^arn:aws[a-z-]*:kinesis:[a-z0-9-]+:\d{12}:stream/[A-Za-z0-9_.-]+$"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, floor_s: float = 30.0) -> float:
    """A poll deadline: what the runner leaves, less room for cleanup, never under the floor."""
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 240.0) - 60.0)


def _summary_when_active(kin, name: str, budget_s: float, metrics: list[str] | None = None) -> dict:
    """The stream summary once it reads ACTIVE (and, given ``metrics``, reports exactly those
    shard-level metrics); raises with the last read when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        summary = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE" and (
            metrics is None or _metric_names(summary) == metrics
        ):
            return summary
        if time.monotonic() > deadline:
            raise AssertionError(
                f"stream reads {summary['StreamStatus']!r} with metrics "
                f"{_metric_names(summary)!r} after {budget_s:.0f}s"
            )
        time.sleep(2)


def _stream_names(kin) -> set[str]:
    names: set[str] = set()
    for page in kin.get_paginator("list_streams").paginate():
        names.update(page.get("StreamNames", []))
    return names


def _metric_names(summary: dict) -> list[str]:
    return sorted(m for e in summary["EnhancedMonitoring"] for m in e["ShardLevelMetrics"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStream refuses ShardCount beside WarmThroughputMiBps and creates nothing, and
    EnableEnhancedMonitoring refuses ALL beside a named metric and leaves monitoring unchanged;
    the legal neighbours (shards alone, the named metric alone) are accepted.
    """
    kin = ctx.client("kinesis")
    refused = ctx.unique_name("sim2real-warmshard-")
    stream = ctx.unique_name("sim2real-metricmix-")

    # A target that wrongly accepts the request has made a stream; delete it either way.
    ctx.on_cleanup(_teardown(
        lambda: kin.delete_stream(StreamName=refused, EnforceConsumerDeletion=True),
        "ResourceNotFoundException",
    ))
    got = _refusal(lambda: kin.create_stream(
        StreamName=refused, ShardCount=1, WarmThroughputMiBps=100
    ))
    assert got == (
        "InvalidArgumentException",
        "Either 'warmThroughputMiBps' or 'shardCount' can be set but not both",
    ), f"CreateStream with ShardCount and WarmThroughputMiBps answered {got!r}"

    kin.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException",
    ))
    before = _summary_when_active(kin, stream, _budget(ctx))
    assert re.fullmatch(_ARN, before["StreamARN"]), (
        f"StreamARN has an unexpected shape: {before['StreamARN']!r}"
    )
    assert _metric_names(before) == [], (
        f"a new stream reported shard-level metrics {_metric_names(before)!r}"
    )

    names = _stream_names(kin)
    assert stream in names, "the stream created with ShardCount alone is missing from ListStreams"
    assert refused not in names, "the refused CreateStream left a stream behind in ListStreams"

    got = _refusal(lambda: kin.enable_enhanced_monitoring(
        StreamName=stream, ShardLevelMetrics=["ALL", "IncomingBytes"]
    ))
    assert got == (
        "InvalidArgumentException", "Metric list cannot have ALL with other metric names."
    ), f"EnableEnhancedMonitoring with ALL and IncomingBytes answered {got!r}"

    after_refusal = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    assert after_refusal["StreamStatus"] == "ACTIVE", (
        f"the refused request moved the stream to {after_refusal['StreamStatus']!r}"
    )
    assert _metric_names(after_refusal) == [], (
        f"the refused request changed the metrics to {_metric_names(after_refusal)!r}"
    )

    out = kin.enable_enhanced_monitoring(StreamName=stream, ShardLevelMetrics=["IncomingBytes"])
    assert sorted(out["DesiredShardLevelMetrics"]) == ["IncomingBytes"], (
        f"the named metric alone set DesiredShardLevelMetrics {out['DesiredShardLevelMetrics']!r}"
    )
    # Raises naming the last StreamStatus and metric list unless both converge in the budget.
    _summary_when_active(kin, stream, _budget(ctx), metrics=["IncomingBytes"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
