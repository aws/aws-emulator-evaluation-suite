"""filter-log-events-quoted-term-keeps-non-alphanumeric-characters."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-quoted-term-keeps-non-alphanumeric-characters"
GROUP = "filter-patterns"
SERVICES = ["logs"]

_LINES = {
    "hyphenated": "order-17 shipped from depot-west",
    "spaced": "order 17 shipped from depot west",
    "phrase": "disk full on node7",
    "reversed": "full disk on node7",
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
    pages = logs.get_paginator("filter_log_events").paginate(
        logGroupName=group, startTime=start_ms, filterPattern=pattern
    )
    return {by_message.get(e["message"], e["message"]) for page in pages for e in page["events"]}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A double-quoted term matches its characters and spaces exactly: "order-17" finds only the
    hyphenated line and "disk full" only that phrase, unlike the same text unquoted.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-quoted-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="app")

    start_ms = int(time.time() * 1000) - 60_000
    logs.put_log_events(
        logGroupName=group,
        logStreamName="app",
        logEvents=[{"timestamp": start_ms + 60_000 + i, "message": m}
                   for i, m in enumerate(_LINES.values())],
    )
    left = ctx.time_left()
    cap = 90.0 if left is None else max(5.0, min(90.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        everything = _labels(logs, group, start_ms, "")
        if everything == set(_LINES):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"after {cap:.0f}s an unfiltered search returned {sorted(everything)!r}")
        time.sleep(2)

    quoted = _labels(logs, group, start_ms, '"order-17"')
    assert quoted == {"hyphenated"}, f'"order-17" must match only the hyphenated line; got {sorted(quoted)!r}'

    bare = _labels(logs, group, start_ms, "order-17")
    assert bare == set(), f"unquoted order-17 is not the literal term and matched {sorted(bare)!r}"

    number = _labels(logs, group, start_ms, "17")
    assert number == {"hyphenated", "spaced"}, (
        f"the term 17 must be found inside order-17 and on its own; got {sorted(number)!r}"
    )

    phrase = _labels(logs, group, start_ms, '"disk full"')
    assert phrase == {"phrase"}, f'"disk full" must match only that phrase in order; got {sorted(phrase)!r}'

    terms = _labels(logs, group, start_ms, "disk full")
    assert terms == {"phrase", "reversed"}, (
        f"unquoted disk full requires both terms in any order; got {sorted(terms)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
