"""insights-sorts-last-outside-stats-or-without-field-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-sorts-last-outside-stats-or-without-field-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_DONE = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SPAN = re.compile(r"\(\[(\d+),(\d+)\]\)$")
_FRUIT = ["fig", "pear", "apple"]


def _budget(ctx, cap_s: float) -> float:
    """Seconds a wait may use: at most ``cap_s``, inside what the runner leaves, never below 20."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(20.0, min(cap_s, left - 45.0))


def _drop_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refused(call) -> tuple[str, str]:
    """(code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartQuery accepted a query it must refuse and answered {answer!r}")


def _statement(message: str) -> str:
    """What the refusal states, cut before any service and request framing appended to it."""
    return (message or "").split(" (Service: ", 1)[0]


def _complete(logs, ctx, group: str, text: str) -> list[dict]:
    """Rows of ``text`` over the group once the query completes, without the @ptr column."""
    qid = logs.start_query(
        logGroupName=group,
        startTime=int(time.time()) - 1800,
        endTime=int(time.time()) + 600,
        queryString=text,
    )["queryId"]
    assert _QUERY_ID.fullmatch(qid or ""), f"StartQuery returned a query id of {len(qid or '')} chars, not a UUID"
    stop_at = time.monotonic() + _budget(ctx, 120.0)
    while True:
        page = logs.get_query_results(queryId=qid)
        if page["status"] in _DONE:
            break
        if time.monotonic() > stop_at:
            raise AssertionError(f"query {text!r} still {page['status']!r} when its wait ran out")
        time.sleep(1.5)
    assert page["status"] == "Complete", f"query {text!r} ended {page['status']!r}"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in page["results"]]


def _names(stored: list, text: str) -> bool:
    """Whether a stored query string is ``text``, alone or after the source clause AWS prepends."""
    return any(s == text or (s or "").endswith(f" | {text}") for s in stored)


def _listed(logs, ctx, group: str, accepted: str) -> list:
    """The group's stored query strings, re-read with backoff until ``accepted`` shows among them."""
    stop_at = time.monotonic() + _budget(ctx, 60.0)
    for attempt in range(1, 11):
        texts, token = [], None
        while True:
            page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
            texts.extend(q.get("queryString") for q in page["queries"])
            token = page.get("nextToken")
            if not token:
                break
        if _names(texts, accepted) or attempt == 10 or time.monotonic() > stop_at:
            return texts
        time.sleep(min(2.0 * attempt, 8.0))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartQuery refuses sortsLast() in a fields command and sortsLast() with no field, each as
    MalformedQueryException with its own message, while stats sortsLast(field) yields the last value.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lq-sortslast-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_group(logs, g))
    logs.create_log_stream(logGroupName=group, logStreamName="basket")
    t0 = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName="basket",
        logEvents=[{"timestamp": t0 + i, "message": json.dumps({"fruit": f})} for i, f in enumerate(_FRUIT)],
    )
    now = int(time.time())

    def start(text):
        return lambda: logs.start_query(logGroupName=group, startTime=now - 1800, endTime=now + 600,
                                        queryString=text)

    # sortsLast is a stats function: a fields command may not carry it. The message echoes the
    # query with its blanks removed, then a span whose offsets sit after whatever the service puts
    # ahead of the query and cover exactly the query's characters.
    in_fields = "fields sortsLast(fruit) as last"
    code, message = _refused(start(in_fields))
    stated = _statement(message)
    span = _SPAN.search(stated)
    assert code == "MalformedQueryException" and span, (
        f"sortsLast in fields: expected MalformedQueryException with a ([start,end]) span, got {code!r}: {stated!r}"
    )
    begin, end = int(span.group(1)), int(span.group(2))
    compact = in_fields.replace(" ", "")
    want = ("MalformedQueryException", f"No aggregation function expression allowed: {compact} ([{begin},{end}])")
    assert (code, stated) == want, f"sortsLast in fields: expected {want!r}, got {(code, stated)!r}"
    assert end - begin == len(in_fields) - 1, (
        f"span [{begin},{end}] covers {end - begin + 1} characters; the refused query has {len(in_fields)}"
    )

    # Inside stats but with no field to sort, the query does not compile.
    no_field = "stats sortsLast() as last"
    code, message = _refused(start(no_field))
    want = ("MalformedQueryException", "Query cannot be compiled")
    assert (code, _statement(message)) == want, f"sortsLast without a field: expected {want!r}, got {(code, message)!r}"

    # Wait until every event is queryable, so the twins below read the whole basket.
    counter = "stats count(*) as seen"
    stop_at = time.monotonic() + _budget(ctx, 180.0)
    for attempt in range(1, 21):
        rows = _complete(logs, ctx, group, counter)
        if rows and rows[0].get("seen") == str(len(_FRUIT)):
            break
        if attempt == 20 or time.monotonic() > stop_at:
            raise AssertionError(f"{counter!r} never counted all {len(_FRUIT)} events; last {rows!r}")
        time.sleep(2)

    # The legal neighbours: the refused stats text with its field present, and the same function
    # beside another aggregate, each run and yield the value that sorts last.
    twin = "stats sortsLast(fruit) as last"
    accepted = "stats sortsLast(fruit) as last, count(*) as seen"
    rows = _complete(logs, ctx, group, twin)
    assert rows == [{"last": max(_FRUIT)}], f"{twin!r} yielded {rows!r}; expected one row last={max(_FRUIT)!r}"
    rows = _complete(logs, ctx, group, accepted)
    want_rows = [{"last": max(_FRUIT), "seen": str(len(_FRUIT))}]
    assert rows == want_rows, f"{accepted!r} yielded {rows!r}; expected {want_rows!r}"

    # Neither refused text became a query on the group, though the accepted one did.
    texts = _listed(logs, ctx, group, accepted)
    assert _names(texts, accepted), f"accepted query missing from the group's queries {texts!r}"
    assert not _names(texts, in_fields) and not _names(texts, no_field), f"a refused query was recorded: {texts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
