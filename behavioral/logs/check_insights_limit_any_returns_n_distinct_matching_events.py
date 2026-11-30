"""insights-limit-any-returns-n-distinct-matching-events."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-limit-any-returns-n-distinct-matching-events"
GROUP = "logs-insights"
SERVICES = ["logs"]

_ENDED = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _purge(logs, name):
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _messages(ctx, logs, group, query, start_s, end_s, wait_s=120.0):
    """The @message column of a finished query, in the order returned."""
    qid = logs.start_query(logGroupNames=[group], startTime=start_s, endTime=end_s,
                           queryString=query)["queryId"]
    left = ctx.time_left()
    stop = time.monotonic() + (min(wait_s, left - 30) if left else wait_s)
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _ENDED:
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{query!r} still {res['status']!r} after {wait_s}s")
        time.sleep(1)
    assert res["status"] == "Complete", f"{query!r} ended {res['status']!r}"
    return [c["value"] for row in res["results"] for c in row if c["field"] == "@message"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`limit any N` returns exactly N distinct events that match the query, or every match when fewer
    exist, while `sort @timestamp desc | limit N` returns exactly the N newest matches.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Limit.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-lany-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _purge(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName="jobs")
    base_ms = int(time.time() * 1000) - 60_000
    matching = [f"job {i} finished" for i in range(6)]
    others = [f"job {i} queued" for i in range(4)]
    events = [{"timestamp": base_ms + 1000 * i, "message": m} for i, m in enumerate(matching)]
    events += [{"timestamp": base_ms + 10_000 + 1000 * i, "message": m} for i, m in enumerate(others)]
    logs.put_log_events(logGroupName=group, logStreamName="jobs", logEvents=events)
    start_s, end_s = base_ms // 1000 - 300, base_ms // 1000 + 300
    where = "filter @message like /finished/ | fields @message"

    # Ingestion is eventually visible: wait for every matching event before sampling.
    deadline = time.monotonic() + 150
    while True:
        everything = _messages(ctx, logs, group, where, start_s, end_s)
        if sorted(everything) == sorted(matching):
            break
        assert time.monotonic() < deadline, f"filter returned {everything!r}, want {matching!r}"
        time.sleep(2)

    sample = _messages(ctx, logs, group, f"{where} | limit any 3", start_s, end_s)
    assert len(sample) == 3, f"limit any 3 returned {len(sample)} rows: {sample!r}"
    assert len(set(sample)) == 3, f"limit any 3 repeated an event: {sample!r}"
    assert set(sample) <= set(matching), f"limit any 3 returned non-matching events: {sample!r}"

    roomy = _messages(ctx, logs, group, f"{where} | limit any 50", start_s, end_s)
    assert sorted(roomy) == sorted(matching), (
        f"limit any 50 over {len(matching)} matches returned {roomy!r}"
    )

    newest = _messages(ctx, logs, group, f"{where} | sort @timestamp desc | limit 3", start_s, end_s)
    assert newest == matching[:-4:-1], (
        f"sort @timestamp desc | limit 3 returned {newest!r}, expected {matching[:-4:-1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
