"""test-event-pattern-anything-but-on-envelope-fields-and-any-escaping-resource."""
from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "test-event-pattern-anything-but-on-envelope-fields-and-any-escaping-resource"
GROUP = "test-event-pattern"
SERVICES = ["events"]

_FIRST = "arn:aws:sns:us-east-1:111122223333:alerts"
_SECOND = "arn:aws:sns:us-east-1:111122223333:digest"


def _envelope(ctx, resources=(_FIRST, _SECOND)):
    return {
        "id": "e58b1f3d-2c07-4a9e-b6d4-71a0c5e2f938", "version": "0",
        "detail-type": "Notice Issued", "source": "example.notices",
        "account": ctx.account, "time": "2024-03-09T12:00:00Z", "region": ctx.region,
        "resources": list(resources), "detail": {"level": "info"},
    }


def _positive(operand) -> list:
    """The matcher list that selects exactly what ``anything-but`` with ``operand`` excludes."""
    if isinstance(operand, list):
        return list(operand)
    return [operand]


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """`anything-but` on a scalar envelope field is the negation of the positive matcher on the same
    event; on `resources` it matches when any element alone escapes, so never an empty list.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    ev = ctx.client("events")
    base = _envelope(ctx)
    other_region = "eu-west-1" if ctx.region != "eu-west-1" else "eu-west-2"
    only_first = _envelope(ctx, resources=(_FIRST,))
    no_resources = _envelope(ctx, resources=())
    cases = [
        ("source", ["example.notices"], base, False),
        ("source", ["example.billing", "example.audit"], base, True),
        ("source", "EXAMPLE.NOTICES", base, True),
        ("detail-type", "Notice Issued", base, False),
        ("detail-type", "Notice Revoked", base, True),
        ("account", ctx.account, base, False),
        ("region", ctx.region, base, False),
        ("region", other_region, base, True),
        ("id", base["id"], base, False),
        ("version", "0", base, False),
        ("version", 0, base, True),
        ("resources", [_FIRST], base, True),
        ("resources", [_FIRST, _SECOND], base, False),
        ("resources", [_FIRST], only_first, False),
        ("resources", {"prefix": "arn:aws:sns:"}, base, False),
        ("resources", {"suffix": ":alerts"}, base, True),
        ("resources", "arn:aws:sns:us-east-1:111122223333:none", no_resources, False),
    ]

    def verdict(field, matchers, event) -> bool:
        return ev.test_event_pattern(EventPattern=json.dumps({field: matchers}),
                                     Event=json.dumps(event))["Result"]

    broken, wrong = [], []
    for field, operand, event, want in cases:
        excluded = verdict(field, [{"anything-but": operand}], event)
        if field == "resources":
            escapes = [verdict(field, [{"anything-but": operand}], {**event, "resources": [r]})
                       for r in event["resources"]]
            related = any(escapes)
        else:
            related = not verdict(field, _positive(operand), event)
        if excluded is not related:
            broken.append((field, operand, event["resources"], excluded, related))
        if excluded is not want:
            wrong.append((field, operand, event["resources"], excluded, want))
    assert not broken, (
        "(field, operand, resources, anything-but, related verdict) where anything-but is not the "
        f"negated positive match on a scalar or the any-element escape on resources: {broken!r}"
    )
    assert not wrong, f"(field, operand, resources, got, expected) anything-but verdicts: {wrong!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
