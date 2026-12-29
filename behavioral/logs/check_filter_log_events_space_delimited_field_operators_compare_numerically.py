"""filter-log-events-space-delimited-field-operators-compare-numerically."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-space-delimited-field-operators-compare-numerically"
GROUP = "filter-patterns"
SERVICES = ["logs"]

# Five space-separated fields per line: id, verb, path, status, bytes. The byte counts differ in
# digit count, so string order ("64" > "512" > "2048" > "1024") disagrees with numeric order
# for every ordering condition on bytes below.
_LINES = {
    "row1": "row1 GET /alpha 200 512",
    "row2": "row2 POST /beta 404 1024",
    "row3": "row3 GET /gamma 503 64",
    "row4": "row4 PUT /delta 301 2048",
}

_CASES = [
    ("[id, verb, path, status, bytes >= 512]", {"row1", "row2", "row4"},
     ">= keeps the bound itself and orders 64 below 512 and 1024 above it"),
    ("[id, verb, path, status, bytes > 512]", {"row2", "row4"},
     "> excludes the bound and orders 64 below it"),
    ("[id, verb, path, status, bytes <= 512]", {"row1", "row3"},
     "<= keeps the bound itself and orders 1024 and 2048 above it"),
    ("[id, verb, path, status, bytes < 512]", {"row3"},
     "< excludes the bound and orders 1024 and 2048 above it"),
    ("[id, verb, path, status = 404, bytes]", {"row2"}, "= selects one value"),
    ("[id, verb, path, status != 404, bytes]", {"row1", "row3", "row4"}, "!= excludes one value"),
    ("[id, verb = P*, path, status, bytes]", {"row2", "row4"}, "a trailing * matches a prefix"),
    ("[id, verb, path = *ta, status, bytes]", {"row2", "row4"}, "a leading * matches a suffix"),
]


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


def _ids(logs, group: str, pattern: str | None, deadline: float) -> set[str]:
    """The row ids of every event FilterLogEvents returns for ``pattern``, all pages read."""
    request = {"logGroupName": group}
    if pattern is not None:
        request["filterPattern"] = pattern
    found: set[str] = set()
    while True:
        page = logs.filter_log_events(**request)
        found.update(e["message"].split(" ", 1)[0] for e in page["events"])
        token = page.get("nextToken")
        if not token or time.monotonic() > deadline:
            return found
        request["nextToken"] = token


def _settled(logs, group: str, pattern: str | None, want: set[str], budget_s: float) -> set[str]:
    """Read ``pattern`` until it answers ``want`` or the budget runs out; returns the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _ids(logs, group, pattern, deadline)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(1.5)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A space-delimited FilterLogEvents pattern applies >, <, >= and <= to a field as numbers, even where
    digit counts make string order disagree, keeping strict and inclusive bounds apart; = and != select
    and exclude one value, and * in a field value matches a prefix or a suffix.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-fle-delim-ops-")
    stream = "delimited-rows"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    base = int(time.time() * 1000) - 120_000
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": base + i * 1000, "message": line}
                   for i, line in enumerate(_LINES.values())],
    )

    # Ingestion is asynchronous: wait until the unfiltered read holds every row.
    left = ctx.time_left()
    left = 240.0 if left is None else left
    budget = max(10.0, min(60.0, left / 3))
    stored = _settled(logs, group, None, set(_LINES), budget)
    assert stored == set(_LINES), (
        f"the unfiltered read never held all four rows; got {sorted(stored)!r}"
    )

    mismatches = {}
    for pattern, want, meaning in _CASES:
        got = _settled(logs, group, pattern, want, 20.0)
        if got != want:
            mismatches[pattern] = f"expected {sorted(want)}, got {sorted(got)} ({meaning})"
    assert not mismatches, f"space-delimited field conditions selected the wrong rows: {mismatches!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
