"""describe-queries-status-outside-enum-rejected."""

from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-queries-status-outside-enum-rejected"
GROUP = "insights-query-validation"
SERVICES = ["logs"]

# The set the service validates against, in the order its message lists it; Unknown is not in it.
STATUS_SET = "[Timeout, Scheduled, Cancelled, Complete, Failed, Running]"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _undo(fn, *gone: str):
    """A cleanup running ``fn``; only the resource's own not-found codes count as already gone."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _listed(logs, group: str, status: str) -> dict[str, str]:
    """queryId -> status for every query DescribeQueries lists on ``group`` under ``status``."""
    seen: dict[str, str] = {}
    kwargs = {"logGroupName": group, "status": status, "maxResults": 1000}
    while True:
        page = logs.describe_queries(**kwargs)
        seen.update({q["queryId"]: q["status"] for q in page.get("queries", [])})
        token = page.get("nextToken")
        if not token:
            return seen
        kwargs["nextToken"] = token


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeQueries filtered by status Complete lists a finished query on the group; a status
    outside the accepted status set, a case variant of Complete and Unknown included, is refused.
    """
    logs = ctx.client("logs")
    # The out-of-set values go unvalidated by the SDK, and a server error is not re-sent.
    raw = ctx.client(
        "logs",
        config=Config(
            parameter_validation=False, retries={"total_max_attempts": 2, "mode": "standard"}
        ),
    )
    group = ctx.unique_name("sim2real-dqst-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _undo(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="main")
    stamp = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName="main",
        logEvents=[{"timestamp": stamp, "message": "status filter probe"}],
    )

    qid = logs.start_query(
        logGroupName=group,
        startTime=stamp // 1000 - 300,
        endTime=stamp // 1000 + 300,
        queryString="stats count(*) as n",
    )["queryId"]
    for attempt in range(30):
        state = logs.get_query_results(queryId=qid)["status"]
        if state not in ("Scheduled", "Running"):
            break
        time.sleep(min(1 + attempt, 5))
    assert state == "Complete", f"the query finished as {state!r}, want 'Complete'"

    # The query listing may trail the query's own status; poll until it lists the query.
    for attempt in range(10):
        complete = _listed(logs, group, "Complete")
        if qid in complete:
            break
        time.sleep(min(2**attempt, 8))
    assert complete.get(qid) == "Complete", (
        f"status=Complete listed {len(complete)} queries on the group, own as "
        f"{complete.get(qid)!r}; want it listed as 'Complete'"
    )
    running = _listed(logs, group, "Running")
    assert qid not in running, "a Complete query was also listed under status=Running"

    for bad in ("Finished", "complete", "Unknown"):
        code, msg = _refusal(lambda s=bad: raw.describe_queries(logGroupName=group, status=s))
        expected = (
            "1 validation error detected: Value at 'status' failed to satisfy constraint: "
            f"Member must satisfy enum value set: {STATUS_SET}"
        )
        assert (code, msg) == ("InvalidParameterException", expected), (
            f"status={bad!r} gave {(code, msg)!r}, want {('InvalidParameterException', expected)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
