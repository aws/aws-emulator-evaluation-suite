"""test-event-pattern-wildcard-misses-values-its-literals-do-not-anchor."""

from __future__ import annotations

import fnmatch
import json

from behavioral_harness import tags

CHECK = "test-event-pattern-wildcard-misses-values-its-literals-do-not-anchor"
GROUP = "test-event-pattern"
SERVICES = ["events"]

WILDCARD = "reports/*/q*.csv"


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A `wildcard` operand is anchored at both ends and case-sensitive: a value with a wrong
    prefix, suffix, case or a trailing extra misses, while its legal neighbours match.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    pattern = {"detail": {"objectKey": [{"wildcard": WILDCARD}]}}

    neighbours = ["reports/2024/q1.csv", "reports/a/b/q4-final.csv", "reports//q.csv"]
    misses = [
        "reports/2024/q1.csv.bak",
        "archive/reports/2024/q1.csv",
        "Reports/2024/q1.csv",
        "reports/2024/Q1.csv",
        "reports/2024/q1.CSV",
        "reports/2024/r1.csv",
        "reports-2024/q1.csv",
    ]
    # The expectation per value is a case-sensitive glob over the whole string; no value here
    # holds a glob metacharacter other than the star, so fnmatchcase computes the same verdict.
    for value in neighbours + misses:
        want = fnmatch.fnmatchcase(value, WILDCARD)
        assert want is (value in neighbours), f"setup: {value!r} classified wrongly by the glob"

    got_neighbours = {v: _verdict(events, pattern, v) for v in neighbours}
    assert all(got_neighbours.values()), (
        f"wildcard {WILDCARD!r} must match each legal neighbour, got {got_neighbours!r}"
    )
    got_misses = {v: _verdict(events, pattern, v) for v in misses}
    matched = sorted(v for v, r in got_misses.items() if r)
    assert not matched, f"wildcard {WILDCARD!r} matched values it does not satisfy: {matched!r}"


def _verdict(events, pattern: dict, value: str) -> bool:
    """TestEventPattern's Result for an event whose detail carries `objectKey = value`."""
    event = {
        "id": "0d9e8f7a-6b5c-4d3e-2f1a-0b9c8d7e6f5a",
        "source": "example.storage",
        "detail-type": "Object Written",
        "account": "111122223333",
        "region": "us-west-2",
        "time": "2024-05-06T07:08:09Z",
        "resources": [],
        "detail": {"objectKey": value},
    }
    out = events.test_event_pattern(EventPattern=json.dumps(pattern), Event=json.dumps(event))
    assert type(out.get("Result")) is bool, f"Result is not a boolean: {out.get('Result')!r}"
    return out["Result"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
