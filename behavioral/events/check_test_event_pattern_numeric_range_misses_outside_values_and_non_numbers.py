"""test-event-pattern-numeric-range-misses-outside-values-and-non-numbers."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "test-event-pattern-numeric-range-misses-outside-values-and-non-numbers"
GROUP = "test-event-pattern"
SERVICES = ["events"]

LOW, HIGH = -2.5, 40


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A `numeric` range `> -2.5, <= 40` misses every number outside it, the open lower bound
    itself, and a numeric string, null or boolean, while numbers inside it and 40 match.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    pattern = {"detail": {"weight": [{"numeric": [">", LOW, "<=", HIGH]}]}}

    def inside(x: float) -> bool:
        return LOW < x <= HIGH

    numbers = [LOW, -2.4999, 0, 39.99, HIGH, 40.0001, 4e1, -3, 1e3]
    want = {repr(n): inside(n) for n in numbers}
    assert any(want.values()) and not all(want.values()), f"setup: {want!r} needs both verdicts"
    got = {repr(n): _verdict(events, pattern, n) for n in numbers}
    assert got == want, f"numeric [> {LOW}, <= {HIGH}] verdicts {got!r}, expected {want!r}"

    # Values of another JSON type never satisfy a numeric operand, even when they spell a number.
    non_numbers = {"string": "10", "null": None, "boolean": True, "object": {"n": 10}}
    got_types = {k: _verdict(events, pattern, v) for k, v in non_numbers.items()}
    matched = sorted(k for k, r in got_types.items() if r)
    assert not matched, f"numeric range matched non-number values: {matched!r} of {got_types!r}"

    got_mixed = _verdict(events, pattern, ["10", 100, None])
    assert got_mixed is False, f"an array with no in-range number gave {got_mixed!r}"
    got_one = _verdict(events, pattern, ["10", 10])
    assert got_one is True, f"an array holding the number 10 gave {got_one!r}, expected True"


def _verdict(events, pattern: dict, value) -> bool:
    """TestEventPattern's Result for an event whose detail carries `weight = value`."""
    event = {
        "id": "2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e",
        "source": "example.scale",
        "detail-type": "Reading",
        "account": "111122223333",
        "region": "us-west-2",
        "time": "2024-09-10T11:12:13Z",
        "resources": [],
        "detail": {"weight": value},
    }
    out = events.test_event_pattern(EventPattern=json.dumps(pattern), Event=json.dumps(event))
    assert type(out.get("Result")) is bool, f"Result is not a boolean: {out.get('Result')!r}"
    return out["Result"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
