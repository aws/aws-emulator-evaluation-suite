"""insights-parse-csv-assigns-columns-to-aliases-in-order."""
from __future__ import annotations

import csv
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-parse-csv-assigns-columns-to-aliases-in-order"
GROUP = "insights"
SERVICES = ["logs"]

_ALIASES = ["yr", "page", "verb", "status", "ms"]
_LINES = [
    "2026,checkout,POST,201,38",
    "2026,search,GET,200,12",
    "2026,cart,,404,7",
    '2026,"home,landing",GET,304,3',
    "2026,admin,PUT,500,90,trailing",
    "standalone",
]
_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(fn, *gone):
    """Teardown for ``fn`` that lets only the given not-found codes pass."""

    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


def _results(logs, qid, budget_s=90.0):
    """Result rows of ``qid`` without @ptr, once its status is terminal (and Complete)."""
    cutoff = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            assert res["status"] == "Complete", f"parse csv query ended {res['status']!r}"
            return [{f["field"]: f["value"] for f in row if f["field"] != "@ptr"} for row in res["results"]]
        if time.monotonic() > cutoff:
            raise AssertionError(f"parse csv query still {res['status']!r} after {budget_s}s")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """parse ... csv as a, b, ... gives each alias the value in its position: a quoted value keeps its
    comma, an empty one is an empty string, values past the aliases are dropped and a short line
    sets only the aliases it reaches.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Parse.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-parsecsv-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="edge")

    t_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName="edge",
        logEvents=[{"timestamp": t_ms + i, "message": line} for i, line in enumerate(_LINES)],
    )
    window = {"logGroupName": group, "startTime": t_ms // 1000 - 600, "endTime": t_ms // 1000 + 600}

    names = ", ".join(_ALIASES)
    query = f"parse @message csv as {names} | display @message, {names}"
    rows = []
    for attempt in range(10):
        qid = logs.start_query(queryString=query, **window)["queryId"]
        assert isinstance(qid, str) and _QUERY_ID.fullmatch(qid), f"StartQuery returned queryId {qid!r}, not a UUID"
        rows = _results(logs, qid)
        if len(rows) == len(_LINES):
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))  # poll-interval: backs off while events land
    got = {r.get("@message"): {k: v for k, v in r.items() if k != "@message"} for r in rows}
    want = {line: dict(zip(_ALIASES, next(csv.reader([line])))) for line in _LINES}
    assert len(rows) == len(_LINES), f"{query!r} returned {len(rows)} rows for {len(_LINES)} events: {rows!r}"
    assert got == want, f"{query!r} extracted {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
