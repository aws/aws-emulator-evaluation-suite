"""filter-log-events-stream-names-over-100-entries-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-stream-names-over-100-entries-rejected"
GROUP = "query"
SERVICES = ["logs"]


def _refusal_of(call):
    """``(code, message)`` the refused ``call`` carries; returning normally fails the check."""
    try:
        body = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the filter was expected to be refused but returned {body!r}")


def _messages(logs, group, names):
    """Sorted messages FilterLogEvents returns from ``names``, all pages."""
    out, token = [], None
    while True:
        extra = {"nextToken": token} if token else {}
        page = logs.filter_log_events(logGroupName=group, logStreamNames=names, startTime=0, **extra)
        out.extend(e["message"] for e in page["events"])
        token = page.get("nextToken")
        if not token:
            return sorted(out)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """FilterLogEvents takes a logStreamNames list of 1 to 100 entries: 100 entries still scope the
    result to the named stream, while 101 entries and an empty list are refused.
    """
    logs = ctx.client("logs")
    # The SDK rejects an empty list itself; the unvalidated client sends it to the service.
    bare = ctx.client("logs", config=Config(parameter_validation=False, retries={"max_attempts": 1}))
    group = ctx.unique_name("sim2real-fltnames-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: logs.delete_log_group(logGroupName=group))
    t = int(time.time() * 1000)
    for stream, words in (("wanted", ["w1", "w2"]), ("other", ["o1"])):
        logs.create_log_stream(logGroupName=group, logStreamName=stream)
        logs.put_log_events(
            logGroupName=group, logStreamName=stream,
            logEvents=[{"timestamp": t + i, "message": w} for i, w in enumerate(words)],
        )

    # A name may repeat, so one real stream fills a list of exactly 100 entries.
    hundred = ["wanted"] * 100
    deadline = time.monotonic() + 90
    while True:
        scoped = _messages(bare, group, hundred)
        if len(scoped) >= 2 or time.monotonic() > deadline:
            break
        time.sleep(3)
    assert scoped == ["w1", "w2"], f"100 copies of 'wanted' returned {scoped!r}, expected ['w1', 'w2']"

    too_many = _refusal_of(lambda: bare.filter_log_events(
        logGroupName=group, logStreamNames=hundred + ["other"], startTime=0))
    assert too_many == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'logStreamNames' failed to satisfy constraint: "
        "Member must have length less than or equal to 100",
    ), f"101 stream names were answered {too_many!r}"

    none_named = _refusal_of(lambda: bare.filter_log_events(
        logGroupName=group, logStreamNames=[], startTime=0))
    assert none_named == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'logStreamNames' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    ), f"an empty logStreamNames list was answered {none_named!r}"

    both = _messages(bare, group, ["wanted", "other"])
    assert both == ["o1", "w1", "w2"], f"naming both streams returned {both!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
