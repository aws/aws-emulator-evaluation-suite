"""test-event-pattern-equals-ignore-case-matches-every-casing-of-its-operand."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "test-event-pattern-equals-ignore-case-matches-every-casing-of-its-operand"
GROUP = "test-event-pattern"
SERVICES = ["events"]

OPERAND = "Shipped-Partial"


@tags("axis:happy-path", "cap:c7", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """`equals-ignore-case` matches every casing of its operand on a top-level and a nested field,
    while the plain string operand matches only the exact casing and a longer value matches neither.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    casings = [OPERAND, OPERAND.lower(), OPERAND.upper(), OPERAND.swapcase()]
    assert len(set(casings)) == 4, f"setup: casings must be distinct, got {casings!r}"

    ignore_case = {"detail": {"status": [{"equals-ignore-case": OPERAND.lower()}]}}
    got = {c: _verdict(events, ignore_case, {"status": c}) for c in casings}
    assert all(got.values()), f"equals-ignore-case must match every casing, got {got!r}"

    top = {"detail-type": [{"equals-ignore-case": "order " + OPERAND.upper()}]}
    got_top = _verdict(events, top, {"status": "x"}, detail_type="Order " + OPERAND)
    assert got_top is True, f"equals-ignore-case on detail-type gave {got_top!r}, expected True"

    # Legal neighbour: the exact-string operand matches only its own casing.
    exact = {"detail": {"status": [OPERAND.lower()]}}
    got_exact = {c: _verdict(events, exact, {"status": c}) for c in casings}
    want_exact = {c: c == OPERAND.lower() for c in casings}
    assert got_exact == want_exact, (
        f"the plain string operand must match only {OPERAND.lower()!r}, got {got_exact!r}"
    )

    longer = OPERAND.upper() + "X"
    got_longer = _verdict(events, ignore_case, {"status": longer})
    assert got_longer is False, f"equals-ignore-case matched the longer value {longer!r}"
    got_array = _verdict(events, ignore_case, {"status": ["pending", OPERAND.upper()]})
    assert got_array is True, f"an array holding one casing gave {got_array!r}, expected True"


def _verdict(events, pattern: dict, detail: dict, detail_type: str = "Order Update") -> bool:
    """TestEventPattern's Result for one event carrying `detail` and `detail_type`."""
    event = {
        "id": "7a6b5c4d-3e2f-4a1b-8c9d-0e1f2a3b4c5d",
        "source": "example.orders",
        "detail-type": detail_type,
        "account": "111122223333",
        "region": "us-west-2",
        "time": "2024-07-08T09:10:11Z",
        "resources": [],
        "detail": detail,
    }
    out = events.test_event_pattern(EventPattern=json.dumps(pattern), Event=json.dumps(event))
    assert type(out.get("Result")) is bool, f"Result is not a boolean: {out.get('Result')!r}"
    return out["Result"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
