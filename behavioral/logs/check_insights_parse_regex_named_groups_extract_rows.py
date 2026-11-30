"""insights-parse-regex-named-groups-extract-rows."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-parse-regex-named-groups-extract-rows"
GROUP = "insights"
SERVICES = ["logs"]

_PATTERN = r"/op=(?<verb>[A-Z]+) user=(?<who>[a-z]+) ms=(?<took>\d+)/"
_SEEDED = [("GET", "alice", 12), ("PUT", "bob", 40), ("GET", "carol", 7), ("DELETE", "dave", 31)]


def _cleanup(fn, *gone):
    """Teardown that re-raises every error except the resource's not-found codes."""

    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


def _answer(logs, qid, budget_s=90.0):
    """(rows as dicts, statistics) of ``qid`` once its status is terminal; it must be Complete."""
    stop = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            assert res["status"] == "Complete", f"query ended {res['status']!r}, not Complete"
            return [{f["field"]: f["value"] for f in row} for row in res["results"]], res["statistics"]
        if time.monotonic() > stop:
            raise AssertionError(f"query still {res['status']!r} after {budget_s}s")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """parse with a regex of named groups adds one field per group to each matching event, leaves an
    unmatched event without them, and stats over a parsed field sums only the events it matched.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Parse.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-parseregex-")
    tag = ctx.unique_name("req")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_cleanup(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="web")
    lines = [f"{tag} op={v} user={u} ms={t}" for v, u, t in _SEEDED]
    lines.append(f"{tag} keepalive sent")
    stamp = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName="web",
        logEvents=[{"timestamp": stamp + i, "message": m} for i, m in enumerate(lines)],
    )
    start, end = stamp // 1000 - 300, stamp // 1000 + 300

    def run_query(text):
        qid = logs.start_query(logGroupName=group, startTime=start, endTime=end, queryString=text)["queryId"]
        return _answer(logs, qid)

    projection = f"filter @message like /{tag}/ | parse @message {_PATTERN} | display verb, who, took"
    rows, stats = [], {}
    for attempt in range(10):
        rows, stats = run_query(projection)
        if stats.get("recordsMatched") == float(len(lines)):
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))  # poll-interval: backs off from 2 s while events land
    assert stats.get("recordsMatched") == float(len(lines)), (
        f"recordsMatched was {stats.get('recordsMatched')!r}, expected {len(lines)}"
    )
    parsed = sorted((r["verb"], r["who"], r["took"]) for r in rows if "verb" in r)
    want = sorted((v, u, str(t)) for v, u, t in _SEEDED)
    assert parsed == want, f"named groups extracted {parsed!r}, expected {want!r}"
    bare = [r for r in rows if "verb" not in r]
    assert len(bare) == 1 and not {"who", "took"} & set(bare[0]), (
        f"the unmatched event must come back once with no parsed field, got {bare!r}"
    )

    totals, _ = run_query(
        f"filter @message like /{tag}/ | parse @message {_PATTERN}"
        " | stats sum(took) as total, count(verb) as hits, count(*) as seen"
    )
    want_row = {"total": str(sum(t for _, _, t in _SEEDED)), "hits": str(len(_SEEDED)), "seen": str(len(lines))}
    assert totals == [want_row], f"stats over parsed fields gave {totals!r}, expected [{want_row!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
