"""insights-coalesce-without-arguments-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-coalesce-without-arguments-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_DONE = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SPAN = re.compile(r"\(\[(\d+),(\d+)\]\)$")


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


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartQuery accepted a query it must refuse and answered {answer!r}")


def _stated(message: str) -> str:
    """The refusal's own statement, ahead of any service and request framing that follows it."""
    return (message or "").split(" (Service: ", 1)[0]


def _answer(logs, ctx, group: str, text: str) -> list[dict]:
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


def _stored_texts(logs, ctx, group: str, present: str) -> list:
    """Query strings DescribeQueries lists for the group, polled until ``present`` is among them."""
    stop_at = time.monotonic() + _budget(ctx, 60.0)
    for attempt in range(1, 11):
        texts, token = [], None
        while True:
            page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
            texts.extend(q.get("queryString") for q in page["queries"])
            token = page.get("nextToken")
            if not token:
                break
        if _names(texts, present) or attempt == 10 or time.monotonic() > stop_at:
            return texts
        time.sleep(min(2.0 * attempt, 8.0))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartQuery refuses coalesce() with no field as MalformedQueryException, Too Few Arguments over
    the query's span, and starts no query, while coalesce of one field runs and yields that field.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lq-coalesce-empty-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_group(logs, g))
    logs.create_log_stream(logGroupName=group, logStreamName="events")
    t0 = int(time.time() * 1000)
    written = {"first": "alpha", "second": "beta"}
    logs.put_log_events(
        logGroupName=group,
        logStreamName="events",
        logEvents=[{"timestamp": t0 + i, "message": json.dumps({"tag": tag, "word": word})}
                   for i, (tag, word) in enumerate(written.items())],
    )

    now = int(time.time())
    refused = "fields coalesce() as chosen"
    code, message = _refusal(
        lambda: logs.start_query(logGroupName=group, startTime=now - 1800, endTime=now + 600,
                                 queryString=refused)
    )
    # The message names the fault and the span of the refused query: its two offsets sit after
    # whatever the service places ahead of the query, and cover exactly the query's characters.
    stated = _stated(message)
    span = _SPAN.search(stated)
    assert span, f"refusal {code!r}: {stated!r} carries no ([start,end]) span"
    begin, end = int(span.group(1)), int(span.group(2))
    expected = ("MalformedQueryException", f"Too Few Arguments ([{begin},{end}])")
    assert (code, stated) == expected, f"expected the refusal {expected!r}, got {(code, stated)!r}"
    assert end - begin == len(refused) - 1, (
        f"span [{begin},{end}] covers {end - begin + 1} characters; the refused query has {len(refused)}"
    )

    # The legal neighbour: the same function over one field is accepted and yields that field.
    stop_at = time.monotonic() + _budget(ctx, 180.0)
    for attempt in range(1, 21):
        rows = _answer(logs, ctx, group, "fields tag, coalesce(word) as chosen")
        got = {r.get("tag"): r.get("chosen") for r in rows}
        if len(got) == len(written):
            break
        if attempt == 20 or time.monotonic() > stop_at:
            raise AssertionError(f"coalesce(word) rows never covered both events; last {got!r}")
        time.sleep(2)
    assert got == written, f"coalesce(word) yielded {got!r}; expected {written!r}"

    # The refused text never became a query on the group, though the accepted ones did.
    texts = _stored_texts(logs, ctx, group, "fields tag, coalesce(word) as chosen")
    assert _names(texts, "fields tag, coalesce(word) as chosen"), f"accepted query missing from {texts!r}"
    assert not _names(texts, refused), f"the refused query appears among the group's queries: {texts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
