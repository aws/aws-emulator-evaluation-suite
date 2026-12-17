"""insights-isvalidip-without-argument-or-unclosed-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-isvalidip-without-argument-or-unclosed-rejected"
GROUP = "insights-grammar"
SERVICES = ["logs"]

_EMPTY_CALL = "fields host, isValidIp() as ok"
_UNCLOSED = "fields host, isValidIp(addr as ok"
_WELL_FORMED = "fields host, isValidIp(addr) as ok | sort host asc"
_LOWER_CASE = "fields host, isvalidip(addr) as ok | sort host asc"
_SPAN = re.compile(r"\(\[(\d+),(\d+)\]\)$")
# Documentation addresses: one valid of each family, a bad octet and a name.
_HOSTS = {"h1": "198.51.100.7", "h2": "2001:db8::42", "h3": "198.51.100.256", "h4": "router.example"}
_VALID = {"h1": "1", "h2": "1", "h3": "0", "h4": "0"}


def _allow(ctx, cap: float) -> float:
    """Seconds for one wait: ``cap`` within the runner's remaining time, 20 at least."""
    left = ctx.time_left()
    return cap if left is None else max(20.0, min(cap, left - 45.0))


def _delete(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _rejection(call) -> tuple[str, str]:
    """The code and leading statement ``call`` is refused with; success raises."""
    try:
        reply = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], (err.get("Message") or "").split(" (Service: ", 1)[0]
    raise AssertionError(f"StartQuery took a query it must refuse and answered {reply!r}")


def _query(logs, ctx, group: str, window: tuple, text: str) -> list[dict]:
    """The completed rows of ``text`` as field->value maps, minus @ptr."""
    qid = logs.start_query(logGroupName=group, startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    stop = time.monotonic() + _allow(ctx, 120.0)
    while True:
        page = logs.get_query_results(queryId=qid)
        if page["status"] not in ("Scheduled", "Running"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{text!r} not finished ({page['status']!r}) within its wait")
        time.sleep(1.0)
    assert page["status"] == "Complete", f"{text!r} ended {page['status']!r}"
    return [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in page["results"]]


def _listed(logs, group: str) -> list[str]:
    """All query strings DescribeQueries returns for ``group``."""
    texts, token = [], None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        texts += [q.get("queryString") or "" for q in page["queries"]]
        token = page.get("nextToken")
        if not token:
            return texts


def _contains(texts: list[str], text: str) -> bool:
    return any(t == text or t.endswith(f" | {text}") for t in texts)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """isValidIp() with no argument is refused as Too Few Arguments and an unclosed isValidIp( by
    position, both MalformedQueryException and never run; isValidIp(addr) in any case runs.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-isvalidip-arity-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _delete(logs, g))
    logs.create_log_stream(logGroupName=group, logStreamName="peers")
    t0 = int(time.time() * 1000) - 60_000
    put = logs.put_log_events(
        logGroupName=group, logStreamName="peers",
        logEvents=[{"timestamp": t0 + 300 * i, "message": json.dumps({"host": h, "addr": a})}
                   for i, (h, a) in enumerate(_HOSTS.items())],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events refused: {put['rejectedLogEventsInfo']!r}"
    window = (t0 // 1000 - 600, int(time.time()) + 300)

    def start(text):
        return lambda: logs.start_query(logGroupName=group, startTime=window[0],
                                        endTime=window[1], queryString=text)

    # The span covers the whole command, after the source clause the service prepends.
    code, stated = _rejection(start(_EMPTY_CALL))
    found = _SPAN.search(stated)
    assert code == "MalformedQueryException" and found, f"isValidIp(): got {code!r} {stated!r}"
    begin = int(found.group(1))
    want = ("MalformedQueryException", f"Too Few Arguments ([{begin},{begin + len(_EMPTY_CALL) - 1}])")
    assert (code, stated) == want, f"isValidIp(): expected {want!r}, got {(code, stated)!r}"

    code, stated = _rejection(start(_UNCLOSED))
    at = begin + _UNCLOSED.index(" as ") + 1
    want = ("MalformedQueryException", f"unexpected symbol found as at line 1 and position {at}")
    assert (code, stated) == want, f"unclosed isValidIp(: expected {want!r}, got {(code, stated)!r}"

    for attempt in range(12):
        tally = _query(logs, ctx, group, window, "stats count(*) as n")
        if tally and tally[0].get("n") == str(len(_HOSTS)):
            break
        assert attempt < 11, f"not every event became queryable; last count {tally!r}"
        time.sleep(2.0)

    # The legal neighbours: one argument, closed, and the same call with the name lower-cased.
    want_rows = [{"host": h, "ok": _VALID[h]} for h in sorted(_HOSTS)]
    for text in (_WELL_FORMED, _LOWER_CASE):
        rows = _query(logs, ctx, group, window, text)
        assert rows == want_rows, f"{text!r}: expected {want_rows!r}, got {rows!r}"

    texts = _listed(logs, group)
    assert _contains(texts, _WELL_FORMED), f"the accepted query is not listed: {texts!r}"
    leaked = [t for t in (_EMPTY_CALL, _UNCLOSED) if _contains(texts, t)]
    assert leaked == [], f"refused queries were recorded: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
