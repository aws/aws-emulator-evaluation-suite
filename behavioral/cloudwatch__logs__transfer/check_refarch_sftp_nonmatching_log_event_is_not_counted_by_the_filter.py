"""refarch-sftp-nonmatching-log-event-is-not-counted-by-the-filter."""

from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sftp-nonmatching-log-event-is-not-counted-by-the-filter"
GROUP = "environment-fidelity"
SERVICES = ['cloudwatch', 'logs']


@tags("axis:negative-delivery", "concern:metrics", "plane:data", "dp:api")
def run(ctx) -> None:
    """A burst of non-matching lines delivered in one PutLogEvents call sums to zero but samples
    exactly one per line, never one per call; a batch of matching lines that follows then sums to
    exactly its own count, proving the zero came from the pattern and not from a filter that never ran.
    """
    group = _make_log_group(ctx)
    namespace = _namespace(ctx)
    _make_filter(ctx, group, namespace)
    non_matching = [
        "INFO Transfer completed for user sftp-user: 4 files",
        "INFO Transfer completed for user sftp-user: 2 files",
        "INFO Transfer completed for user sftp-user: 9 files",
    ]
    _put_lines(ctx, group, "sftp-user-session", non_matching)

    got = _poll(lambda: _metric(ctx, namespace), lambda m: m["samples"] >= len(non_matching),
                timeout_s=180.0, interval_s=5.0,
                description="all non-matching lines from one PutLogEvents call produced a sample each")
    assert got["sum"] == 0.0, (
        f"{len(non_matching)} lines with no ERROR token summed to {got['sum']!r}; the literal "
        f"pattern must not match any of them, and defaultValue 0 means each still contributes a "
        f"zero — {got['points']!r}"
    )
    assert got["samples"] == float(len(non_matching)), (
        f"one PutLogEvents call carrying {len(non_matching)} non-matching lines produced "
        f"{got['samples']!r} samples, expected exactly {float(len(non_matching))!r}: the filter "
        f"evaluates each log event in the batch, not once per API call"
    )

    # The control: the same group, the same filter, a batch that DOES match, in one call too.
    matching = [
        "ERROR Transfer failed for user sftp-user: connection reset",
        "ERROR Transfer failed for user sftp-user: connection reset",
    ]
    _put_lines(ctx, group, "sftp-user-session", matching)
    after = _poll(lambda: _metric(ctx, namespace), lambda m: m["sum"] >= len(matching),
                  timeout_s=180.0, interval_s=5.0,
                  description="the matching batch incremented SftpErrors by its own count")
    assert after["sum"] == float(len(matching)), (
        f"after {len(non_matching)} non-matching and {len(matching)} matching lines the sum is "
        f"{after['sum']!r}, expected {float(len(matching))!r} — the zero above must be the "
        f"pattern working, not the filter never running"
    )
    assert after["samples"] == float(len(non_matching) + len(matching)), (
        f"the {len(non_matching) + len(matching)} lines across both batches produced "
        f"{after['samples']!r} samples, expected {float(len(non_matching) + len(matching))!r} — "
        f"every line in both batches was evaluated"
    )

def _make_log_group(ctx, **kwargs) -> str:
    """A log group under the /aws/transfer/ path, tokenised so it cannot collide."""
    logs = ctx.client("logs")
    name = "/aws/transfer/" + ctx.unique_name("sim2real-refarch-sftp-")
    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK}, **kwargs)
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
