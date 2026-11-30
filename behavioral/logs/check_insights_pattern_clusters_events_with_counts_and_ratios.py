"""insights-pattern-clusters-events-with-counts-and-ratios."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-pattern-clusters-events-with-counts-and-ratios"
GROUP = "insights"
SERVICES = ["logs"]

_END_STATES = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _results(ctx, logs, group: str, query: str) -> list[dict]:
    """Rows of one completed Logs Insights query over the group's last half hour."""
    now = int(time.time())
    qid = logs.start_query(
        logGroupName=group, startTime=now - 1800, endTime=now + 600, queryString=query
    )["queryId"]
    deadline = time.monotonic() + min(90.0, ctx.time_left() or 90.0)
    while True:
        out = logs.get_query_results(queryId=qid)
        if out["status"] in _END_STATES:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{query!r} did not finish; status {out['status']!r}")
        time.sleep(1.0)
    assert out["status"] == "Complete", f"{query!r} ended {out['status']!r}"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in out["results"]]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """pattern @message folds events that differ only in variable tokens into one row whose
    @sampleCount counts them and whose @ratio is that count over every queried event.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Pattern.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-pattern-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="app")

    ids = [4107, 4219, 4388, 4452, 4561, 4693]
    lines = [f"payment {pid} settled in {20 + 7 * i} ms" for i, pid in enumerate(ids)]
    lines += ["scheduler heartbeat ok"] * 3
    start = int(time.time() * 1000) - 180_000
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="app",
        logEvents=[{"timestamp": start + 1000 * i, "message": m} for i, m in enumerate(lines)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events refused: {put['rejectedLogEventsInfo']!r}"

    seen: list[dict] = []
    for _ in range(15):
        seen = _results(ctx, logs, group, "stats count(*) as total")
        if seen and seen[0].get("total") == str(len(lines)):
            break
        time.sleep(2.0)
    else:
        raise AssertionError(f"{len(lines)} events never became queryable; last {seen!r}")

    rows = _results(ctx, logs, group, "pattern @message | sort @sampleCount desc")
    assert len(rows) == 2, f"expected 2 patterns over the two message shapes, got {rows!r}"
    counts = [int(r["@sampleCount"]) for r in rows]
    assert counts == [6, 3], f"@sampleCount per pattern was {counts!r}, expected [6, 3]"
    for r in rows:
        want = int(r["@sampleCount"]) / len(lines)
        assert abs(float(r["@ratio"]) - want) < 0.01, f"@ratio {r['@ratio']!r} for {r!r}, want {want:.3f}"

    varied, fixed = rows[0]["@pattern"], rows[1]["@pattern"]
    assert fixed == "scheduler heartbeat ok", f"an invariant line's pattern was {fixed!r}"
    assert varied.startswith("payment ") and varied.endswith(" ms"), f"payment pattern was {varied!r}"
    leaked = [str(pid) for pid in ids if str(pid) in varied]
    assert leaked == [], f"the payment pattern kept per-event ids {leaked!r} instead of a token: {varied!r}"

    # A filter ahead of pattern leaves one shape, which then covers every remaining event.
    only = _results(ctx, logs, group, "filter @message like /payment/ | pattern @message")
    assert [int(r["@sampleCount"]) for r in only] == [6], f"filtered pattern rows were {only!r}"
    assert only[0]["@pattern"] == varied, (
        f"the filtered pattern {only[0]['@pattern']!r} differs from the unfiltered {varied!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
