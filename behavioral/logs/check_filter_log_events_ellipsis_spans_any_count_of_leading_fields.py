"""filter-log-events-ellipsis-spans-any-count-of-leading-fields."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-ellipsis-spans-any-count-of-leading-fields"
GROUP = "filter-patterns"
SERVICES = ["logs"]

# Access-log lines with zero to seven fields ahead of the request, status and size columns.
_LINES = {
    "two_lead": "10.0.0.1 alpha GET /a.html 404 120",
    "three_lead": "10.0.0.2 beta gamma GET /b.html 404 300",
    "no_lead": "/c.html 404 7",
    "seven_lead": "x 10.0.0.3 a b c d GET /d.html 404 9",
    "txt_two_lead": "10.0.0.4 alpha GET /e.txt 404 11",
    "ok_two_lead": "10.0.0.5 alpha GET /f.html 200 12",
}


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _labels(logs, group, start_ms, pattern):
    """Labels of every event FilterLogEvents returns for ``pattern``, across all pages."""
    by_message = {m: k for k, m in _LINES.items()}
    found = set()
    pages = logs.get_paginator("filter_log_events").paginate(
        logGroupName=group, startTime=start_ms, filterPattern=pattern
    )
    for page in pages:
        for event in page["events"]:
            found.add(by_message.get(event["message"], event["message"]))
    return found


def _until_all_searchable(ctx, logs, group, start_ms):
    """Poll an unfiltered search until every written line is returned."""
    left = ctx.time_left()
    cap = 90.0 if left is None else max(5.0, min(90.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        seen = _labels(logs, group, start_ms, "")
        if seen == set(_LINES):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"after {cap:.0f}s an unfiltered search returned only {sorted(seen)!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An ellipsis in a space-delimited pattern stands for any number of unnamed fields, none
    included, while a pattern of named fields binds each field by position from the left.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-ellipsis-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="access")

    start_ms = int(time.time() * 1000) - 60_000
    now_ms = start_ms + 60_000
    logs.put_log_events(
        logGroupName=group,
        logStreamName="access",
        logEvents=[{"timestamp": now_ms + i, "message": m} for i, m in enumerate(_LINES.values())],
    )
    _until_all_searchable(ctx, logs, group, start_ms)

    leading = _labels(logs, group, start_ms, "[..., request=*.html*, status=404, bytes]")
    assert leading == {"two_lead", "three_lead", "no_lead", "seven_lead"}, (
        "a leading ellipsis must absorb zero through seven fields and keep only .html 404 lines; "
        f"got {sorted(leading)!r}"
    )

    middle = _labels(logs, group, start_ms, "[ip, ..., status=404, bytes]")
    assert middle == {"two_lead", "three_lead", "no_lead", "seven_lead", "txt_two_lead"}, (
        "an ellipsis between a named first field and the last two must match every 404 line; "
        f"got {sorted(middle)!r}"
    )

    fixed = _labels(logs, group, start_ms, "[ip, user, method, request=*.html*, status=404, bytes]")
    assert fixed == {"two_lead"}, (
        "six named fields bind by position, so only the two-leading-field .html 404 line matches; "
        f"got {sorted(fixed)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
