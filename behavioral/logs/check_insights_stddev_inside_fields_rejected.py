"""insights-stddev-inside-fields-rejected."""
from __future__ import annotations

import json
import math
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-stddev-inside-fields-rejected"
GROUP = "insights-query"
SERVICES = ["logs"]

_ENDINGS = frozenset({"Complete", "Failed", "Cancelled", "Timeout", "Unknown"})
_REQUEST_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is already gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _complete(logs, request: dict, *, budget_s: float = 90.0) -> list[dict]:
    """Run a query until it finishes and return its rows; any end but Complete fails."""
    handle = logs.start_query(**request)["queryId"]
    limit = time.monotonic() + budget_s
    while True:
        out = logs.get_query_results(queryId=handle)
        if out["status"] in _ENDINGS:
            assert out["status"] == "Complete", f"{request['queryString']!r} finished {out!r}"
            return [{c["field"]: c["value"] for c in row} for row in out["results"]]
        assert time.monotonic() < limit, f"{request['queryString']!r} still {out['status']!r}"
        time.sleep(1.5)


def _refused_by_start(logs, request: dict):
    """Code, message and request id StartQuery refused with; acceptance stops it and fails."""
    try:
        began = logs.start_query(**request)
    except ClientError as exc:
        error = exc.response["Error"]
        body = error.get("Message", "")
        # Only the message carries the service-side request id it quotes.
        tail = re.search(r"Request ID: (\S+); Proxy: null\)$", body)
        if not (tail and _REQUEST_ID.fullmatch(tail.group(1))):
            raise AssertionError(f"the refusal quotes no uuid-shaped request id: {body!r}")
        return error["Code"], body, tail.group(1)
    logs.stop_query(queryId=began["queryId"])
    raise AssertionError(f"StartQuery let {request['queryString']!r} run: {began!r}")


def _group_history(logs, group: str) -> list[str]:
    """Query strings DescribeQueries returns for ``group`` over every page."""
    texts, marker = [], None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": marker} if marker else {}))
        texts += [q.get("queryString", "") for q in page.get("queries", [])]
        marker = page.get("nextToken")
        if not marker:
            return texts


def _history_once_listed(logs, group: str, query: str) -> list[str]:
    """Re-read the group's query history until ``query`` shows up, failing after a bounded wait."""
    delay = 1.0
    for _ in range(10):
        texts = _group_history(logs, group)
        if query in texts:
            return texts
        time.sleep(delay)
        delay = min(delay * 1.5, 4.0)
    raise AssertionError(f"{query!r} never appeared in DescribeQueries; last {texts!r}")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """stddev() is an aggregation, so fields stddev(f) is refused at StartQuery over the whole
    command's span, while stats stddev(f) answers the population standard deviation of f.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-sdfields-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda name=group: logs.delete_log_group(logGroupName=name),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="payloads")

    sizes = [2, 4, 4, 4, 5, 5, 7, 9]
    t0_ms = int(time.time() * 1000) - 80_000
    logs.put_log_events(logGroupName=group, logStreamName="payloads", logEvents=[
        {"timestamp": t0_ms + i * 600, "message": json.dumps({"kb": kb})}
        for i, kb in enumerate(sizes)])
    since, until = t0_ms // 1000 - 25, t0_ms // 1000 + 220
    where = {"logGroupNames": [group], "startTime": since, "endTime": until}

    # Freshly written events take a moment to become visible to queries.
    counted = [{"total": str(len(sizes))}]
    wait = 1.0
    for _ in range(12):
        now = _complete(logs, {**where, "queryString": "stats count(*) as total"})
        if now == counted:
            break
        time.sleep(wait)
        wait = min(wait * 1.5, 2.0)
    assert now == counted, f"the group never reached {counted!r}; last read {now!r}"

    good = "stats stddev(kb) as spread"
    rows = _complete(logs, {**where, "queryString": good})
    mean = sum(sizes) / len(sizes)
    population = math.sqrt(sum((s - mean) ** 2 for s in sizes) / len(sizes))
    assert len(rows) == 1 and set(rows[0]) == {"spread"}, f"{good!r} rows were {rows!r}"
    assert abs(float(rows[0]["spread"]) - population) < 1e-3, (
        f"{good!r} gave {rows[0]['spread']!r}, expected population deviation {population!r}")

    bad = "fields stddev(kb) as spread"
    code, message, request_id = _refused_by_start(logs, {**where, "queryString": bad})
    # Offsets count within the query as rewritten behind the service's own source clause.
    lead = f'SOURCE "{group}" START={since * 1000} END={until * 1000 + 999} | '
    squeezed = bad.replace(" ", "")
    detail = (f"No aggregation function expression allowed: {squeezed} "
              f"([{len(lead)},{len(lead) + len(bad) - 1}])")
    expected = (f"{detail} (Service: AWSLogs; Status Code: 400; Error Code: "
                f"MalformedQueryException; Request ID: {request_id}; Proxy: null)")
    assert (code, message) == ("MalformedQueryException", expected), (
        f"{bad!r} got {code!r} {message!r}; expected {expected!r}")

    seen = _history_once_listed(logs, group, lead + good)
    assert lead + bad not in seen, f"DescribeQueries lists the refused query: {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
