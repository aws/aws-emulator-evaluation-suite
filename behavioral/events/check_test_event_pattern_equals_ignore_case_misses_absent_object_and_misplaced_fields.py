"""test-event-pattern-equals-ignore-case-misses-absent-object-and-misplaced-fields."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "test-event-pattern-equals-ignore-case-misses-absent-object-and-misplaced-fields"
GROUP = "test-event-pattern"
SERVICES = ["events"]

PATTERN = {"detail": {"carrier": {"mode": [{"equals-ignore-case": "Air Freight"}]}}}


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """`equals-ignore-case` on a nested leaf misses when the leaf is absent, holds an object or
    an empty string, sits at another depth, or differs by a space or a hyphen.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")

    # Legal neighbour: another casing of the operand at the patterned path matches.
    control = _judge(events, ctx.region, {"carrier": {"mode": "AIR freight"}})
    assert control is True, f"'AIR freight' at detail.carrier.mode gave {control!r}, want True"

    misses = {
        "leaf-absent": {"carrier": {"service": "air freight"}},
        "parent-absent": {"mode": "air freight"},
        "leaf-is-object": {"carrier": {"mode": {"name": "air freight"}}},
        "leaf-empty-string": {"carrier": {"mode": ""}},
        "one-level-deeper": {"carrier": {"mode-info": {"mode": "air freight"}}},
        "double-space": {"carrier": {"mode": "air  freight"}},
        "hyphenated": {"carrier": {"mode": "air-freight"}},
        "missing-space": {"carrier": {"mode": "airfreight"}},
    }
    got = {name: _judge(events, ctx.region, detail) for name, detail in misses.items()}
    matched = sorted(name for name, result in got.items() if result)
    assert not matched, f"equals-ignore-case 'Air Freight' matched {matched!r}; verdicts {got!r}"


def _judge(events, region: str, detail: dict) -> bool:
    """Result of TestEventPattern for PATTERN and an event carrying `detail`."""
    event = {
        "id": "8e7d6c5b-4a39-4281-9f0e-d1c2b3a4f5e6",
        "source": "example.shipping",
        "detail-type": "Consignment Booked",
        "account": "111122223333",
        "region": region,
        "time": "2025-03-04T05:06:07Z",
        "resources": [],
        "detail": detail,
    }
    out = events.test_event_pattern(EventPattern=json.dumps(PATTERN), Event=json.dumps(event))
    assert type(out.get("Result")) is bool, f"Result is not a boolean: {out.get('Result')!r}"
    return out["Result"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
