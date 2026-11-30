"""start-query-string-over-ten-thousand-chars-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-query-string-over-ten-thousand-chars-rejected"
GROUP = "validation"
SERVICES = ["logs"]

_QUERY_LIMIT = 10000


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_group(logs, name: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _padded(head: str, tail: str, size: int) -> str:
    """A query of exactly ``size`` characters: whitespace between two commands fills the gap."""
    text = head + " " * (size - len(head) - len(tail)) + tail
    assert len(text) == size, f"built a {len(text)}-character query, wanted {size}"
    return text


def _finished(logs, query_id: str) -> dict:
    """Poll GetQueryResults until the query leaves Scheduled/Running."""
    deadline = time.monotonic() + 120
    while True:
        answer = logs.get_query_results(queryId=query_id)
        if answer["status"] not in ("Scheduled", "Running"):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {answer['status']!r} after 120 s")
        time.sleep(2)


def _listed_until(logs, group: str, want: set) -> set:
    """Query ids DescribeQueries lists for ``group``, polled until every id in ``want`` shows."""
    deadline = time.monotonic() + 60
    while True:
        listed = {
            q["queryId"]
            for q in logs.describe_queries(logGroupName=group, maxResults=100)["queries"]
        }
        if want <= listed or time.monotonic() > deadline:
            return listed
        time.sleep(3)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A Logs Insights query string of exactly 10000 characters runs and returns the group's events;
    one character more is refused at StartQuery and no query is registered for the group.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-qlen-")
    stream = "ingest"
    marker = ctx.unique_name("qlenmark")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    base = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": base + n, "message": f"{marker} item={n}"} for n in range(3)],
    )

    head = "fields @message"
    tail = f"| filter @message like /{marker}/ | sort @timestamp asc"
    window = {"startTime": base // 1000 - 300, "endTime": base // 1000 + 300}

    # Ingested events reach Insights a little after PutLogEvents returns: rerun until visible.
    started = []
    rows = []
    for attempt in range(8):
        query_id = logs.start_query(
            logGroupName=group, queryString=_padded(head, tail, _QUERY_LIMIT), **window
        )["queryId"]
        started.append(query_id)
        answer = _finished(logs, query_id)
        assert answer["status"] == "Complete", f"the 10000-character query ended {answer['status']!r}"
        rows = [
            {cell["field"]: cell["value"] for cell in row} for row in answer["results"]
        ]
        if len(rows) == 3:
            break
        time.sleep(min(2 ** attempt, 20))
    messages = [row.get("@message") for row in rows]
    assert messages == [f"{marker} item={n}" for n in range(3)], (
        f"the 10000-character query returned {messages!r}"
    )

    got = _refusal(
        lambda: logs.start_query(
            logGroupName=group, queryString=_padded(head, tail, _QUERY_LIMIT + 1), **window
        )
    )
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'queryString' failed to satisfy constraint: "
        "Member must have length less than or equal to 10000",
    ), f"a 10001-character query gave {got!r}"

    listed = _listed_until(logs, group, set(started))
    assert listed == set(started), (
        f"DescribeQueries for the group lists {len(listed)} queries; expected exactly the "
        f"{len(started)} accepted ones, extra={len(listed - set(started))}, "
        f"missing={len(set(started) - listed)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
