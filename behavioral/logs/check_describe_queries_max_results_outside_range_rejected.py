"""describe-queries-max-results-outside-range-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-queries-max-results-outside-range-rejected"
GROUP = "pagination"
SERVICES = ["logs"]

_EVENTS = 3


def _refusal(call):
    """The (code, message) a refused call returns; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until(read, done, what: str, attempts: int = 10):
    """Poll ``read()`` with backoff until ``done(value)``; raise naming the last value otherwise."""
    value = None
    for attempt in range(attempts):
        value = read()
        if done(value):
            return value
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"{what} never held; last read was {value!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """DescribeQueries lists a log group's Insights queries with a maxResults of 1 to 1000: 1 caps a
    page at one query and 1000 lists both run here, while 0 and 1001 are refused with a range message.
    """
    logs = ctx.client("logs")
    # The SDK checks the lower bound locally; the raw client lets the service judge both bounds.
    raw = ctx.client("logs", config=Config(parameter_validation=False, retries={"max_attempts": 1}))

    group = ctx.unique_name("sim2real-dq-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName="feed")

    now_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName="feed",
        logEvents=[{"timestamp": now_ms + i, "message": f"reading {i}"} for i in range(_EVENTS)],
    )
    _until(
        lambda: logs.filter_log_events(logGroupName=group)["events"],
        lambda events: len(events) == _EVENTS,
        f"FilterLogEvents returning all {_EVENTS} events",
    )

    window = {"startTime": now_ms // 1000 - 600, "endTime": now_ms // 1000 + 600}
    counted = logs.start_query(logGroupName=group, queryString="stats count(*) as n", **window)
    listed = logs.start_query(logGroupName=group, queryString="fields @message | limit 1", **window)
    own = sorted([counted["queryId"], listed["queryId"]])

    result = _until(
        lambda: logs.get_query_results(queryId=counted["queryId"]),
        lambda r: r["status"] == "Complete",
        "the count query reaching Complete",
        attempts=12,
    )
    cells = {c["field"]: c["value"] for row in result["results"] for c in row}
    assert cells.get("n") == str(_EVENTS), f"count(*) over {_EVENTS} events answered {cells!r}"

    widest = _until(
        lambda: logs.describe_queries(logGroupName=group, maxResults=1000)["queries"],
        lambda qs: sorted(q["queryId"] for q in qs) == own,
        "maxResults=1000 listing both queries",
    )
    assert all(q["logGroupName"] == group for q in widest), f"queries named other groups: {widest!r}"

    narrow = logs.describe_queries(logGroupName=group, maxResults=1)
    assert len(narrow["queries"]) == 1, f"maxResults=1 returned {len(narrow['queries'])} queries"
    assert narrow["queries"][0]["queryId"] in own, "maxResults=1 returned a query not run here"

    below = _refusal(lambda: raw.describe_queries(logGroupName=group, maxResults=0))
    assert below == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
        "Member must have value greater than or equal to 1",
    ), f"maxResults=0 answered {below!r}"

    above = _refusal(lambda: raw.describe_queries(logGroupName=group, maxResults=1001))
    assert above == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 1000",
    ), f"maxResults=1001 answered {above!r}"


def _drop_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
