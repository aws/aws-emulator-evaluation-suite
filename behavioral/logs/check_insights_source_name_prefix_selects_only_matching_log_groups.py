"""insights-source-name-prefix-selects-only-matching-log-groups."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-source-name-prefix-selects-only-matching-log-groups"
GROUP = "logs-insights"
SERVICES = ["logs"]

_DONE = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _remove(logs, name):
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _finished(ctx, logs, query_id, limit_s=120.0):
    """GetQueryResults once the query has stopped running."""
    left = ctx.time_left()
    stop = time.monotonic() + (min(limit_s, left - 30) if left else limit_s)
    while True:
        out = logs.get_query_results(queryId=query_id)
        if out["status"] in _DONE:
            return out
        if time.monotonic() > stop:
            raise AssertionError(f"query {out['status']!r} after {limit_s}s")
        time.sleep(1)


def _per_group(ctx, logs, query, start_s, end_s):
    """Event counts by @log for a query that names its log groups only through SOURCE."""
    qid = logs.start_query(startTime=start_s, endTime=end_s, queryString=query)["queryId"]
    out = _finished(ctx, logs, qid)
    assert out["status"] == "Complete", f"{query!r} ended {out['status']!r}"
    counts = {}
    for row in out["results"]:
        cells = {c["field"]: c["value"] for c in row}
        counts[cells["@log"]] = cells["n"]
    return counts


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`SOURCE logGroups(namePrefix: [...])` in a StartQuery with no log group parameter scans exactly
    the log groups whose names start with a listed prefix, and a shorter prefix widens the scan.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Source.html
    """
    logs = ctx.client("logs")
    stem = ctx.unique_name("sim2real-behav-lg-src-")
    inside = [f"{stem}-app-east", f"{stem}-app-west"]
    outside = f"{stem}-db"
    planted = {inside[0]: 2, inside[1]: 3, outside: 4}

    now_ms = int(time.time() * 1000)
    for name, n in planted.items():
        logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
        ctx.on_cleanup(lambda g=name: _remove(logs, g))
        logs.create_log_stream(logGroupName=name, logStreamName="main")
        logs.put_log_events(
            logGroupName=name, logStreamName="main",
            logEvents=[{"timestamp": now_ms + i, "message": f"record {i} of {name}"} for i in range(n)],
        )

    start_s, end_s = now_ms // 1000 - 300, now_ms // 1000 + 300
    wide = f"SOURCE logGroups(namePrefix: ['{stem}']) | stats count(*) as n by @log"
    want_wide = {f"{ctx.account}:{g}": str(n) for g, n in planted.items()}

    # Ingestion and log-group discovery are eventually visible: poll until all three are counted.
    deadline = time.monotonic() + 180
    while True:
        try:
            got_wide = _per_group(ctx, logs, wide, start_s, end_s)
        except ClientError as exc:
            err = exc.response["Error"]
            # A freshly created group joins the SOURCE selection only once it is discovered.
            if (err["Code"], err["Message"]) != ("ValidationException",
                                                 "No log groups were found for the query."):
                raise
            got_wide = {}
        if got_wide == want_wide:
            break
        assert time.monotonic() < deadline, (
            f"prefix {stem!r} counted {got_wide!r}, expected all three groups {want_wide!r}"
        )
        time.sleep(2)

    narrow = f"SOURCE logGroups(namePrefix: ['{stem}-app-']) | stats count(*) as n by @log"
    got = _per_group(ctx, logs, narrow, start_s, end_s)
    want = {f"{ctx.account}:{g}": str(planted[g]) for g in inside}
    assert got == want, f"prefix '<stem>-app-' counted {got!r}, expected only the two app groups {want!r}"

    pair = (f"SOURCE logGroups(namePrefix: ['{stem}-app-west', '{stem}-db']) "
            "| stats count(*) as n by @log")
    got = _per_group(ctx, logs, pair, start_s, end_s)
    want = {f"{ctx.account}:{g}": str(planted[g]) for g in (inside[1], outside)}
    assert got == want, f"two listed prefixes counted {got!r}, expected their two groups {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
