"""test-event-pattern-suffix-matches-envelope-fields-and-an-empty-operand-matches-every-string."""
from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "test-event-pattern-suffix-matches-envelope-fields-and-an-empty-operand-matches-every-string"
GROUP = "test-event-pattern"
SERVICES = ["events"]

_MISSING = object()


def _envelope(ctx, resources=("arn:aws:sqs:us-east-1:111122223333:intake",
                              "arn:aws:sqs:us-east-1:111122223333:outbox"), label=_MISSING):
    return {
        "id": "4a7d2c90-e1b3-4f65-8d0a-c3e9b17f5a28", "version": "0",
        "detail-type": "Parcel Scanned", "source": "example.logistics",
        "account": ctx.account, "time": "2024-03-09T12:00:00Z", "region": ctx.region,
        "resources": list(resources), "detail": {} if label is _MISSING else {"label": label},
    }


def _nest(path, matchers) -> dict:
    """The pattern that applies ``matchers`` at the field ``path`` names."""
    pattern = matchers
    for key in reversed(path):
        pattern = {key: pattern}
    return pattern


def _ends(value, operand) -> bool:
    """Whether a string at ``value``, or a string element of it, ends with ``operand``."""
    items = value if isinstance(value, list) else [value]
    return any(isinstance(v, str) and v.endswith(operand) for v in items)


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """`suffix` gives the same verdict as the wildcard `*` followed by its operand, on each envelope
    field and any element of `resources`; an empty operand matches every string, never a number,
    null or absent field.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    ev = ctx.client("events")
    base = _envelope(ctx)
    cases = [
        (("source",), ".logistics", base, True),
        (("source",), ".Logistics", base, False),
        (("detail-type",), " Scanned", base, True),
        (("region",), ctx.region[-3:], base, True),
        (("account",), ctx.account[-4:], base, True),
        (("time",), ":00Z", base, True),
        (("id",), "5a28", base, True),
        (("version",), "0", base, True),
        (("resources",), ":outbox", base, True),
        (("resources",), ":intake", base, True),
        (("resources",), ":archive", base, False),
        (("resources",), "x", _envelope(ctx, resources=()), False),
        (("detail", "label"), "", _envelope(ctx, label="fragile"), True),
        (("detail", "label"), "", _envelope(ctx, label=""), True),
        (("detail", "label"), "", _envelope(ctx, label=["", 4]), True),
        (("detail", "label"), "", _envelope(ctx, label=4), False),
        (("detail", "label"), "", _envelope(ctx, label=None), False),
        (("detail", "label"), "", _envelope(ctx), False),
    ]

    def verdict(path, matcher, event) -> bool:
        return ev.test_event_pattern(EventPattern=json.dumps(_nest(path, [matcher])),
                                     Event=json.dumps(event))["Result"]

    unequal, wrong = [], []
    for path, operand, event, want in cases:
        by_suffix = verdict(path, {"suffix": operand}, event)
        by_wildcard = verdict(path, {"wildcard": "*" + operand}, event)
        value = event
        for key in path:
            value = value.get(key) if isinstance(value, dict) else None
        if by_suffix is not by_wildcard:
            unequal.append((path, operand, value, by_suffix, by_wildcard))
        if by_suffix is not want or want is not _ends(value, operand):
            wrong.append((path, operand, value, by_suffix, want))
    assert not unequal, (
        f"(field, operand, value, suffix, wildcard) where suffix and the leading-star wildcard "
        f"disagree: {unequal!r}"
    )
    assert not wrong, f"(field, operand, value, got, expected) suffix verdicts: {wrong!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
