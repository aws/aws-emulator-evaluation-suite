"""test-event-pattern-numeric-one-sided-comparators-miss-their-open-bound-and-absent-fields."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "test-event-pattern-numeric-one-sided-comparators-miss-their-open-bound-and-absent-fields"
GROUP = "test-event-pattern"
SERVICES = ["events"]


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """One-sided `numeric` comparators miss their own open bound and every number on its far
    side, an absent or empty-array field, and an `$or` of two comparisons when neither holds.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")

    def judge(pattern: dict, detail: dict) -> bool:
        return _judge(events, ctx.region, pattern, detail)

    comparators = {
        ">": (10, [10.000001, 11, 1e6], [10, 9.999999, -1e9]),
        "<": (-4, [-4.5, -100], [-4, -3.999, 0]),
        ">=": (0.25, [0.25, 7], [0.2499, -0.25]),
        "<=": (2e3, [2000, -1], [2000.001, 3e3]),
    }
    for op, (bound, hits, misses) in comparators.items():
        pattern = {"detail": {"load": [{"numeric": [op, bound]}]}}
        got_hits = {repr(v): judge(pattern, {"load": v}) for v in hits}
        assert all(got_hits.values()), f"numeric [{op!r}, {bound}] must match {got_hits!r}"
        got_misses = {repr(v): judge(pattern, {"load": v}) for v in misses}
        matched = sorted(k for k, r in got_misses.items() if r)
        assert not matched, f"numeric [{op!r}, {bound}] matched {matched!r} of {got_misses!r}"

    above = {"detail": {"load": [{"numeric": [">", 10]}]}}
    shapes = {
        "field-absent": {"other": 50},
        "empty-array": {"load": []},
        "nested": {"load": {"v": 50}},
    }
    got_shapes = {k: judge(above, d) for k, d in shapes.items()}
    matched = sorted(k for k, r in got_shapes.items() if r)
    assert not matched, f"numeric ['>', 10] matched non-number shapes {matched!r} of {got_shapes!r}"

    either = {"detail": {"$or": [{"cpu": [{"numeric": [">", 90]}]},
                                 {"mem": [{"numeric": [">=", 75]}]}]}}
    got_or = {
        "neither": judge(either, {"cpu": 90, "mem": 74.9}),
        "cpu-only": judge(either, {"cpu": 90.5, "mem": 10}),
        "mem-only": judge(either, {"cpu": 5, "mem": 75}),
    }
    want_or = {"neither": False, "cpu-only": True, "mem-only": True}
    assert got_or == want_or, f"$or of numeric comparisons gave {got_or!r}, want {want_or!r}"


def _judge(events, region: str, pattern: dict, detail: dict) -> bool:
    """Result of TestEventPattern for an event carrying `detail`."""
    event = {
        "id": "5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d",
        "source": "example.telemetry",
        "detail-type": "Host Sample",
        "account": "111122223333",
        "region": region,
        "time": "2025-05-06T07:08:09Z",
        "resources": [],
        "detail": detail,
    }
    out = events.test_event_pattern(EventPattern=json.dumps(pattern), Event=json.dumps(event))
    assert type(out.get("Result")) is bool, f"Result is not a boolean: {out.get('Result')!r}"
    return out["Result"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
