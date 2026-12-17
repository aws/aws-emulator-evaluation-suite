"""insights-count-distinct-of-log-stream-and-case-variants."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-count-distinct-of-log-stream-and-case-variants"
GROUP = "insights"
SERVICES = ["logs"]

# stream -> the (host, severity) of each event written to it; "spare" stays empty.
_WRITES = {
    "east": [("h1", "ERROR"), ("h1", "error"), ("h2", "Warn")],
    "west": [("h1", "Error"), ("h2", "WARN"), ("h2", "warn"), ("h3", "ERROR")],
    "spare": [],
}


def _delete_unless_gone(undo):
    """Cleanup that runs ``undo`` and tolerates only the log group already being gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


def _complete_rows(logs, group: str, window: tuple[int, int], text: str) -> list[dict]:
    """The rows of ``text`` over ``window`` once the query is Complete, @ptr dropped."""
    qid = logs.start_query(
        logGroupNames=[group], startTime=window[0], endTime=window[1], queryString=text
    )["queryId"]
    give_up = time.monotonic() + 120
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] == "Complete":
            return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"}
                    for row in res["results"]]
        assert res["status"] in ("Scheduled", "Running"), (
            f"{text!r} finished as {res['status']!r} instead of Complete"
        )
        assert time.monotonic() < give_up, f"{text!r} was still {res['status']!r} after 120 s"
        time.sleep(1)


def _await_indexed(logs, group: str, window: tuple[int, int], total: int) -> None:
    """Insights indexes asynchronously: re-count until every seeded event is visible."""
    last = None
    for _ in range(25):
        last = _complete_rows(logs, group, window, "stats count(*) as seen")
        if last == [{"seen": str(total)}]:
            return
        time.sleep(2)
    raise AssertionError(f"Insights never counted all {total} seeded events; last count {last!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """count_distinct(@logStream) counts the streams that hold matching events, not every stream,
    and count_distinct on a text field is case-sensitive until the operand is tolower()'d.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-cdstream-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_delete_unless_gone(lambda: logs.delete_log_group(logGroupName=group)))
    base_ms = int(time.time() * 1000) - 15_000
    for stream, events in _WRITES.items():
        logs.create_log_stream(logGroupName=group, logStreamName=stream)
        if events:
            logs.put_log_events(
                logGroupName=group,
                logStreamName=stream,
                logEvents=[{"timestamp": base_ms + i * 30,
                            "message": json.dumps({"host": h, "sev": s})}
                           for i, (h, s) in enumerate(events)],
            )
    window = (base_ms // 1000 - 300, base_ms // 1000 + 600)
    total = sum(len(v) for v in _WRITES.values())
    _await_indexed(logs, group, window, total)

    listed = {s["logStreamName"] for s in logs.describe_log_streams(logGroupName=group)["logStreams"]}
    assert listed == set(_WRITES), f"the group lists streams {sorted(listed)!r}, expected {sorted(_WRITES)!r}"

    everything = [(stream, h, s) for stream, events in _WRITES.items() for h, s in events]
    overall = _complete_rows(
        logs, group, window,
        "stats count_distinct(@logStream) as streams, count_distinct(sev) as exact,"
        " count_distinct(tolower(sev)) as folded, count(*) as n",
    )
    want = [{
        "streams": str(len({e[0] for e in everything})),
        "exact": str(len({e[2] for e in everything})),
        "folded": str(len({e[2].lower() for e in everything})),
        "n": str(total),
    }]
    assert overall == want, f"count_distinct over every event gave {overall!r}, expected {want!r}"

    per_host = _complete_rows(
        logs, group, window, "stats count_distinct(@logStream) as streams by host | sort host asc"
    )
    hosts = sorted({e[1] for e in everything})
    want_hosts = [{"host": h, "streams": str(len({e[0] for e in everything if e[1] == h}))}
                  for h in hosts]
    assert per_host == want_hosts, (
        f"count_distinct(@logStream) by host gave {per_host!r}, expected {want_hosts!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
