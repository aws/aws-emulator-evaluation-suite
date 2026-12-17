"""test-event-pattern-exists-finds-a-leaf-in-any-element-of-a-mixed-array."""
from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "test-event-pattern-exists-finds-a-leaf-in-any-element-of-a-mixed-array"
GROUP = "test-event-pattern"
SERVICES = ["events"]

# (label, value of detail.tag, whether a leaf sits at detail.tag)
_VALUES = [
    ("null-only", [None], True),
    ("boolean-only", [True], True),
    ("empty-object-then-string", [{}, "blue"], True),
    ("object-then-number", [{"shade": 2}, 3], True),
    ("empty-array-then-string", [[], "blue"], True),
    ("null-then-empty-object", [None, {}], True),
    ("array-holding-a-number", [[7]], True),
    ("empty-object-only", [{}], False),
    ("object-only", [{"shade": "dark"}], False),
    ("empty-array-only", [[]], False),
]


def _envelope(ctx, tag) -> str:
    return json.dumps({
        "id": "6e1f0b2a-93c4-4d58-a7e2-1b0c9d8f4a63", "version": "0",
        "detail-type": "Item Labelled", "source": "example.catalog",
        "account": ctx.account, "time": "2024-03-09T12:00:00Z", "region": ctx.region,
        "resources": [], "detail": {"tag": tag},
    })


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """`exists: true` on an array is the disjunction of its verdicts on each element sent alone,
    so one scalar or null beside objects or arrays satisfies it; `exists: false` is its complement.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    ev = ctx.client("events")
    present = json.dumps({"detail": {"tag": [{"exists": True}]}})
    absent = json.dumps({"detail": {"tag": [{"exists": False}]}})

    def verdict(pattern, tag) -> bool:
        return ev.test_event_pattern(EventPattern=pattern, Event=_envelope(ctx, tag))["Result"]

    alone = {}
    not_disjunction, not_complement, wrong = [], [], []
    for label, tag, leaf in _VALUES:
        singles = []
        for element in tag:
            key = json.dumps(element)
            if key not in alone:
                alone[key] = verdict(present, element)
            singles.append(alone[key])
        yes = verdict(present, tag)
        no = verdict(absent, tag)
        if yes is not any(singles):
            not_disjunction.append((label, yes, singles))
        if no is yes:
            not_complement.append((label, yes, no))
        if yes is not leaf:
            wrong.append((label, yes, leaf))
    assert not not_disjunction, (
        f"(label, array verdict, per-element verdicts) where exists:true on the array is not the "
        f"disjunction over its elements: {not_disjunction!r}"
    )
    assert not not_complement, (
        f"(label, exists:true, exists:false) pairs that are not complementary: {not_complement!r}"
    )
    assert not wrong, f"(label, exists:true, expected) verdicts that are wrong: {wrong!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
