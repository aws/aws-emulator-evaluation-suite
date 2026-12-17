"""insights-dedup-without-a-field-or-with-a-dangling-comma-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-dedup-without-a-field-or-with-a-dangling-comma-rejected"
GROUP = "insights-grammar"
SERVICES = ["logs"]

_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

_ENVELOPE = re.compile(
    r"^(?P<head>.*) \(Service: AWSLogs; Status Code: 400; Error Code: (?P<code>\w+); "
    r"Request ID: [0-9a-f-]+; Proxy: null\)$"
)


def _teardown(undo, *not_found: str):
    """Run ``undo``; a failure other than the resource's own not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(start) -> tuple[str, str]:
    """(code, message ahead of the service's request envelope) of the refused ``start``."""
    try:
        accepted = start()
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        env = _ENVELOPE.match(message)
        assert env and env["code"] == code, f"{code} message lacks its envelope: {message!r}"
        return code, env["head"]
    raise AssertionError(f"StartQuery accepted a query it must refuse: {accepted!r}")


def _compiled(logs, group: str) -> list[str]:
    """Every query text DescribeQueries lists for ``group``."""
    texts, token = [], None
    while True:
        kw = {"logGroupName": group, "maxResults": 100}
        if token:
            kw["nextToken"] = token
        page = logs.describe_queries(**kw)
        texts += [q["queryString"] for q in page["queries"]]
        token = page.get("nextToken")
        if not token:
            return texts


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartQuery refuses dedup with no field, or with a comma and no field after it, as a parse error
    at the end of the query and starts nothing; dedup with the field keeps one row per value.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-dedup-bad-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="orders")

    now = int(time.time())
    t = (now - 600) * 1000
    regions = ["emea", "apac", "emea", "amer", "apac", "emea"]
    logs.put_log_events(
        logGroupName=group, logStreamName="orders",
        logEvents=[{"timestamp": t + 2000 * i, "message": f"region={r} ticket={100 + i}"}
                   for i, r in enumerate(regions)],
    )
    window = (now - 1800, now + 600)

    def start(text: str):
        return lambda: logs.start_query(
            logGroupName=group, startTime=window[0], endTime=window[1], queryString=text
        )

    head = "parse @message 'region=* ticket=*' as region, ticket | sort ticket desc"
    legal = f"{head} | dedup region"

    # The legal neighbour: the newest ticket per region, once every event is queryable.
    want = [{"region": "amer", "ticket": "103"}, {"region": "apac", "ticket": "104"},
            {"region": "emea", "ticket": "105"}]
    stop = time.monotonic() + min(180.0, max(30.0, (ctx.time_left() or 240.0) - 60.0))
    while True:
        qid = start(f"{legal} | limit 10")()["queryId"]
        assert _QUERY_ID.fullmatch(qid), f"StartQuery returned queryId {qid!r}, expected a lowercase UUID"
        deadline = time.monotonic() + 60.0
        while True:
            res = logs.get_query_results(queryId=qid)
            if res["status"] not in ("Scheduled", "Running"):
                break
            assert time.monotonic() < deadline, f"the dedup query stayed {res['status']!r}"
            time.sleep(1)
        assert res["status"] == "Complete", f"the dedup query ended {res['status']!r}"
        rows = sorted(({c["field"]: c["value"] for c in row if c["field"] in ("region", "ticket")}
                       for row in res["results"]), key=lambda r: r["region"])
        if rows == want:
            break
        assert time.monotonic() < stop, f"dedup region returned {rows!r}, expected {want!r}"
        time.sleep(2)

    # DescribeQueries lists a started query by its compiled text: a prefix naming the source and
    # window, then the query as sent. Parse-error positions count from the start of that text.
    listed = []
    until = time.monotonic() + 60.0
    while not any(q.endswith(f"{legal} | limit 10") for q in listed):
        assert time.monotonic() < until, f"DescribeQueries never listed the dedup query; saw {listed!r}"
        time.sleep(2)
        listed = _compiled(logs, group)
    control = next(q for q in listed if q.endswith(f"{legal} | limit 10"))
    prefix = control[: -len(f"{legal} | limit 10")]

    refused = [f"{head} | dedup", f"{head} | dedup region,"]
    for text in refused:
        got = _refusal(start(text))
        assert got == (
            "MalformedQueryException",
            f"unexpected symbol found <EOF> at line 1 and position {len(prefix) + len(text)}",
        ), f"{text!r} was refused with {got!r}; the compiled prefix is {len(prefix)} characters"

    after = _compiled(logs, group)
    started = [q for q in after if q in {prefix + text for text in refused}]
    assert started == [], f"refused dedup queries were listed as started: {started!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
