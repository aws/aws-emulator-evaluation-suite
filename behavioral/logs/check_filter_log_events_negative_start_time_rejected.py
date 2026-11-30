"""filter-log-events-negative-start-time-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-negative-start-time-rejected"
GROUP = "query"
SERVICES = ["logs"]


def _answer_error(call):
    """The (code, message) pair ``call`` is refused with; it raises if the call succeeds."""
    try:
        page = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"FilterLogEvents should have been refused, it returned {page!r}")


def _all_events(logs, **query):
    """Every event FilterLogEvents returns for ``query``, following nextToken."""
    found, token = [], None
    while True:
        page = logs.filter_log_events(**query, **({"nextToken": token} if token else {}))
        found.extend(page["events"])
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """FilterLogEvents refuses a startTime of -1 ms, while startTime 0, the epoch itself, is a
    valid lower bound that returns every stored event of the group.
    """
    logs = ctx.client("logs")
    # The SDK enforces the minimum itself; the unvalidated client lets the service answer -1.
    loose = ctx.client("logs", config=Config(parameter_validation=False, retries={"max_attempts": 1}))
    group = ctx.unique_name("sim2real-fltstart-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: logs.delete_log_group(logGroupName=group))
    logs.create_log_stream(logGroupName=group, logStreamName="epoch-bound")

    stamp = int(time.time() * 1000)
    lines = [f"line-{n}" for n in range(3)]
    logs.put_log_events(
        logGroupName=group, logStreamName="epoch-bound",
        logEvents=[{"timestamp": stamp + n, "message": m} for n, m in enumerate(lines)],
    )

    deadline = time.monotonic() + 90
    while True:
        from_epoch = _all_events(loose, logGroupName=group, startTime=0)
        if len(from_epoch) >= len(lines) or time.monotonic() > deadline:
            break
        time.sleep(3)
    assert sorted(e["message"] for e in from_epoch) == lines, (
        f"startTime=0 returned {[e['message'] for e in from_epoch]!r}, expected {lines!r}")

    refused = _answer_error(lambda: loose.filter_log_events(logGroupName=group, startTime=-1))
    assert refused == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'startTime' failed to satisfy constraint: "
        "Member must have value greater than or equal to 0",
    ), f"startTime=-1 was answered {refused!r}"

    windowed = _all_events(loose, logGroupName=group, startTime=stamp + 1)
    assert sorted(e["message"] for e in windowed) == lines[1:], (
        f"startTime past the first event returned {[e['message'] for e in windowed]!r}, "
        f"expected {lines[1:]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
