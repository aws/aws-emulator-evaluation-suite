"""insights-filter-with-a-missing-operand-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-filter-with-a-missing-operand-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_FINAL = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
_TAIL = re.compile(
    r" \(Service: AWSLogs; Status Code: 400; Error Code: (\w+); Request ID: [0-9a-f-]{36}; Proxy: null\)$"
)
_EOF = re.compile(r"unexpected symbol found <EOF> at line 1 and position (\d+)")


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


def _refused(fn) -> tuple[str, str]:
    """(code, text before the request suffix) of the refusal ``fn`` raises; a success raises."""
    try:
        accepted = fn()
    except ClientError as exc:
        code = exc.response["Error"].get("Code", "")
        message = exc.response["Error"].get("Message", "")
        tail = _TAIL.search(message)
        assert tail and tail.group(1) == code, f"no AWSLogs request suffix for {code!r}: {message!r}"
        return code, message[: tail.start()]
    raise AssertionError(f"StartQuery started a query AWS refuses: {accepted!r}")


def _rows(ctx, logs, group: str, text: str) -> list[dict]:
    """Rows of ``text`` run to completion over the group's last half hour."""
    now = int(time.time())
    qid = logs.start_query(
        logGroupName=group, startTime=now - 1800, endTime=now + 600, queryString=text
    )["queryId"]
    deadline = time.monotonic() + min(90.0, ctx.time_left() or 90.0)
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _FINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{text!r} never finished, status {res['status']!r}")
        time.sleep(1.0)
    assert res["status"] == "Complete", f"{text!r} finished {res['status']!r}"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in res["results"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartQuery refuses a filter whose comparison or like has no right-hand operand at the end of
    the query and starts no query, while the completed filters select exactly the matching events.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Filter.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-filterop-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="web")
    statuses = [200, 503, 404, 500, 201, 502]
    t = int(time.time() * 1000) - 120_000
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="web",
        logEvents=[
            {"timestamp": t + 250 * i, "message": f'{{"status": {s}, "req": "r{i}"}}'}
            for i, s in enumerate(statuses)
        ],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events refused: {put['rejectedLogEventsInfo']!r}"

    now = int(time.time())
    broken = ["fields req | filter status >", "filter req like"]
    ends = []
    for text in broken:
        code, message = _refused(
            lambda q=text: logs.start_query(
                logGroupName=group, startTime=now - 1800, endTime=now + 600, queryString=q
            )
        )
        hit = _EOF.fullmatch(message)
        pos = hit.group(1) if hit else "<none>"
        assert (code, message) == (
            "MalformedQueryException", f"unexpected symbol found <EOF> at line 1 and position {pos}"
        ), f"{text!r} was refused with {(code, message)!r}"
        ends.append(int(pos))
    # Both refusals point at the end of the query, so their positions differ by the length gap.
    gap = len(broken[0]) - len(broken[1])
    assert ends[0] - ends[1] == gap, f"<EOF> positions {ends!r} are not {gap} apart"

    listed = logs.describe_queries(logGroupName=group)["queries"]
    assert listed == [], f"refused queries left {len(listed)} query record(s): {listed!r}"

    # The legal neighbours: the same filters with their operand present.
    found: list[dict] = []
    for _ in range(15):
        found = _rows(ctx, logs, group, "fields req | filter status > 499 | sort req asc")
        if len(found) == 3:
            break
        time.sleep(2.0)
    assert [r["req"] for r in found] == ["r1", "r3", "r5"], f"status > 499 selected {found!r}"
    liked = _rows(ctx, logs, group, "fields req, status | filter req like /^r[02]$/ | sort req asc")
    assert liked == [{"req": "r0", "status": "200"}, {"req": "r2", "status": "404"}], (
        f"req like /^r[02]$/ selected {liked!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
