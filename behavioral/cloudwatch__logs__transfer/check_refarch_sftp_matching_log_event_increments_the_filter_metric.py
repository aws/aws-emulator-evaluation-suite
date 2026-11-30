"""refarch-sftp-matching-log-event-increments-the-filter-metric."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sftp-matching-log-event-increments-the-filter-metric"
GROUP = "environment-fidelity"
SERVICES = ['cloudwatch', 'logs']


@tags("axis:happy-path", "concern:metrics", "plane:data", "dp:api")
def run(ctx) -> None:
    """A log line matching the filter pattern becomes a CloudWatch datapoint on SftpErrors.

    Sum, SampleCount and the aggregate statistics must be consistent with exactly one matching
    event — what distinguishes an emulator that aggregates from one that stores and echoes.
    """
    group = _make_log_group(ctx)
    namespace = _namespace(ctx)
    _make_filter(ctx, group, namespace)
    _put_lines(ctx, group, "sftp-user-session", [
        "2026-09-13T00:00:00Z ERROR Transfer failed for user sftp-user: connection reset",
    ])

    got = _poll(lambda: _metric(ctx, namespace), lambda m: m["buckets"] > 0,
                timeout_s=180.0, interval_s=5.0,
                description=f"a datapoint appeared on SftpErrors in {namespace!r}")
    assert got["sum"] == 1.0, (
        f"SftpErrors sums to {got['sum']!r} after one matching line; the filter's metricValue is 1 "
        f"per match, so exactly 1.0 is the arithmetic — {got['points']!r}"
    )
    assert got["samples"] == 1.0, (
        f"SftpErrors reports {got['samples']!r} samples for one log line; the SampleCount is the "
        f"number of log events the filter evaluated, not the number that matched"
    )
    maximum = _metric(ctx, namespace, statistics=("Maximum", "Minimum", "Average"))["points"]
    assert maximum and maximum[0]["Maximum"] == 1.0 and maximum[0]["Average"] == 1.0, (
        f"the aggregate statistics are {maximum!r}; a single value of 1.0 must produce "
        f"Maximum=Average=1.0, which is what distinguishes an emulator that AGGREGATES from one "
        f"that stores and echoes datapoints"
    )

def _make_log_group(ctx, **kwargs) -> str:
    """A log group under the /aws/transfer/ path, tokenised so it cannot collide."""
    logs = ctx.client("logs")
    name = "/aws/transfer/" + ctx.unique_name("sim2real-refarch-sftp-")
    logs.create_log_group(logGroupName=name, tags={"Sim2RealOwner": "behavioral-suite"}, **kwargs)
    ctx.on_cleanup(lambda: _drop_log_group(ctx, name))
    return name

def _drop_log_group(ctx, name: str) -> None:
    try:
        ctx.client("logs").delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

def _namespace(ctx) -> str:
    """A tokenised metric namespace.

    SftpErrors is published into the literal namespace `SFTP/Transfer`. The METRIC
    NAME is the part the derivation depends on and is kept verbatim; the namespace is tokenised
    because it is account-and-region scoped shared state, and two runs publishing into one
    namespace would read each other's datapoints as their own.
    """
    return "SFTP/Transfer/" + ctx.unique_name("sim2real-refarch-sftp-")

def _make_filter(ctx, group: str, namespace: str, *, pattern: str = "ERROR") -> str:
    """The metric filter: a LITERAL pattern incrementing SftpErrors by 1, default 0."""
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-refarch-sftp-mf-")
    logs.put_metric_filter(
        logGroupName=group, filterName=name, filterPattern=pattern,
        metricTransformations=[{"metricName": "SftpErrors", "metricNamespace": namespace,
                               "metricValue": "1", "defaultValue": 0}])
    ctx.on_cleanup(lambda: _drop_filter(ctx, group, name))
    return name

def _drop_filter(ctx, group: str, name: str) -> None:
    try:
        ctx.client("logs").delete_metric_filter(logGroupName=group, filterName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

def _put_lines(ctx, group: str, stream: str, messages: list[str]) -> None:
    """Append log lines with server-side-acceptable timestamps, creating the stream on first use."""
    logs = ctx.client("logs")
    try:
        logs.create_log_stream(logGroupName=group, logStreamName=stream)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceAlreadyExistsException":
            raise
    now = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": now + i, "message": m} for i, m in enumerate(messages)])

def _metric(ctx, namespace: str, *, period: int = 300, minutes: int = 15,
            statistics: tuple[str, ...] = ("Sum", "SampleCount")) -> dict:
    """SftpErrors aggregated over the whole window. Never gates on the metric CATALOGUE.

    `list_metrics` lags long after the datapoints are readable, so polling for a metric to appear in
    it is a false timeout rather than a fidelity finding. This reads the VALUE.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    resp = ctx.client("cloudwatch").get_metric_statistics(
        Namespace=namespace, MetricName="SftpErrors",
        StartTime=now - datetime.timedelta(minutes=minutes),
        EndTime=now + datetime.timedelta(minutes=5),
        Period=period, Statistics=list(statistics))
    points = resp["Datapoints"]
    return {"buckets": len(points),
            "sum": sum(p.get("Sum", 0.0) for p in points),
            "samples": sum(p.get("SampleCount", 0.0) for p in points),
            "points": points}

def _poll(probe, predicate, *, timeout_s=180.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
