"""insights-sortslast-in-filter-or-sort-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-sortslast-in-filter-or-sort-rejected"
GROUP = "insights-grammar"
SERVICES = ["logs"]

_IN_FILTER = "filter sortsLast(v) = 'item2'"
_IN_SORT = "sort sortsLast(v) desc"
_STAR = "stats sortsLast(*) as last"
_FILTER_AFTER = "stats sortsLast(v) as last by grp | filter last = 'item10'"
_SORT_AFTER = "stats sortsLast(v) as last by grp | sort last desc"
_SPAN = re.compile(r"\(\[(\d+),(\d+)\]\)$")


def _cap(ctx, cap: float) -> float:
    """A wait of at most ``cap`` seconds that fits what the runner has left; never below 20."""
    left = ctx.time_left()
    return cap if left is None else max(20.0, min(cap, left - 45.0))


def _gone(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refused_with(call) -> tuple[str, str]:
    """(code, statement before the service framing); an accepted ``call`` fails here."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], (err.get("Message") or "").split(" (Service: ", 1)[0]
    raise AssertionError(f"StartQuery should refuse this query, it answered {answer!r}")


def _finished(logs, ctx, group: str, window: tuple, text: str) -> list[dict]:
    """``text``'s rows once Complete, as field->value dicts with @ptr left out."""
    qid = logs.start_query(logGroupName=group, startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    stop = time.monotonic() + _cap(ctx, 120.0)
    while True:
        page = logs.get_query_results(queryId=qid)
        if page["status"] not in ("Scheduled", "Running"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{text!r} still {page['status']!r} at the end of its wait")
        time.sleep(1.0)
    assert page["status"] == "Complete", f"{text!r} ended {page['status']!r}"
    return [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in page["results"]]


def _recorded(logs, group: str) -> list[str]:
    """Query strings DescribeQueries lists for ``group``, every page."""
    seen, token = [], None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        seen += [q.get("queryString") or "" for q in page["queries"]]
        token = page.get("nextToken")
        if not token:
            return seen


def _among(seen: list[str], text: str) -> bool:
    return any(s == text or s.endswith(f" | {text}") for s in seen)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """sortsLast inside filter, inside sort, or over * is refused as MalformedQueryException with
    its own message and runs nothing; filter and sort on the sortsLast result after stats run.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-sortslast-clause-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _gone(logs, g))
    logs.create_log_stream(logGroupName=group, logStreamName="pairs")
    start_ms = int(time.time() * 1000) - 60_000
    # Each group's newest value is not the one that sorts last.
    values = [("red", "item10"), ("red", "item2"), ("blue", "30"), ("blue", "apple")]
    put = logs.put_log_events(
        logGroupName=group, logStreamName="pairs",
        logEvents=[{"timestamp": start_ms + 400 * i, "message": json.dumps({"grp": g, "v": v})}
                   for i, (g, v) in enumerate(values)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events refused: {put['rejectedLogEventsInfo']!r}"
    window = (start_ms // 1000 - 600, int(time.time()) + 300)

    def start(text):
        return lambda: logs.start_query(logGroupName=group, startTime=window[0],
                                        endTime=window[1], queryString=text)

    # An aggregate in filter: the message echoes the command with blanks removed and a span over
    # it, offset by the source clause the service puts ahead of the query.
    code, stated = _refused_with(start(_IN_FILTER))
    found = _SPAN.search(stated)
    assert code == "MalformedQueryException" and found, f"sortsLast in filter: got {code!r} {stated!r}"
    begin = int(found.group(1))
    compact = _IN_FILTER.replace(" ", "")
    want = ("MalformedQueryException",
            f"No aggregation function expression allowed: {compact} ([{begin},{begin + len(_IN_FILTER) - 1}])")
    assert (code, stated) == want, f"sortsLast in filter: expected {want!r}, got {(code, stated)!r}"

    # sort takes a field, not a call: the parser stops at the opening parenthesis.
    code, stated = _refused_with(start(_IN_SORT))
    want = ("MalformedQueryException",
            f"unexpected symbol found ( at line 1 and position {begin + _IN_SORT.index('(')}")
    assert (code, stated) == want, f"sortsLast in sort: expected {want!r}, got {(code, stated)!r}"

    code, stated = _refused_with(start(_STAR))
    want = ("MalformedQueryException", "Query cannot be compiled")
    assert (code, stated) == want, f"sortsLast(*): expected {want!r}, got {(code, stated)!r}"

    for attempt in range(12):
        tally = _finished(logs, ctx, group, window, "stats count(*) as n")
        if tally and tally[0].get("n") == str(len(values)):
            break
        assert attempt < 11, f"not every event became queryable; last count {tally!r}"
        time.sleep(2.0)

    # The legal neighbours: the same filter and sort applied to the aggregate stats produced.
    rows = _finished(logs, ctx, group, window, _FILTER_AFTER)
    assert rows == [{"grp": "red", "last": "item10"}], f"{_FILTER_AFTER!r} gave {rows!r}"
    rows = _finished(logs, ctx, group, window, _SORT_AFTER)
    # Descending natural order: the number value 30 sorts after every text, so it comes first.
    want_rows = [{"grp": "blue", "last": "30"}, {"grp": "red", "last": "item10"}]
    assert rows == want_rows, f"{_SORT_AFTER!r}: expected {want_rows!r}, got {rows!r}"

    seen = _recorded(logs, group)
    assert _among(seen, _FILTER_AFTER) and _among(seen, _SORT_AFTER), f"accepted queries not listed: {seen!r}"
    leaked = [t for t in (_IN_FILTER, _IN_SORT, _STAR) if _among(seen, t)]
    assert leaked == [], f"refused queries were recorded: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
