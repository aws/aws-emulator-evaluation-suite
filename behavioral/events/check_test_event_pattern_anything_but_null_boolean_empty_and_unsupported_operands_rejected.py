"""test-event-pattern-anything-but-null-boolean-empty-and-unsupported-operands-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-event-pattern-anything-but-null-boolean-empty-and-unsupported-operands-rejected"
GROUP = "test-event-pattern"
SERVICES = ["events"]

_SCALAR = "Value of anything-but must be an array or single string/number value."
_LIST_TYPE = "Inside anything but list, start|null|boolean is not supported."

# (operand, token the parser stops after, reason, whether the position line is repeated,
#  the legal neighbour matcher, its verdict on the value "idle")
_REFUSED = [
    (None, "null", _SCALAR, False, {"anything-but": "null"}, True),
    (True, "true", _SCALAR, False, {"anything-but": "true"}, True),
    ([], "[]", "Inside anything but list, either all values are number or string, "
               "mixed type is not supported", False, {"anything-but": [""]}, True),
    ([None], "[null", _LIST_TYPE, True, {"anything-but": ["idle"]}, False),
    ([True], "[true", _LIST_TYPE, True, {"anything-but": ["true"]}, True),
    ({}, "{}", "Anything-But expression name not found", False,
     {"anything-but": {"prefix": "id"}}, False),
    ({"numeric": [">", 1]}, '{"numeric": [', "Unsupported anything-but pattern: numeric", False,
     {"numeric": [">", 1]}, False),
    ({"exists": True}, '{"exists": true', "Unsupported anything-but pattern: exists", False,
     {"exists": True}, True),
    ({"cidr": "10.0.0.0/8"}, '{"cidr": "', "Unsupported anything-but pattern: cidr", False,
     {"cidr": "10.0.0.0/8"}, False),
    ({"suffix": ""}, '{"suffix": ""', "Null prefix/suffix not allowed", False,
     {"anything-but": {"suffix": "le"}}, False),
]

# (operand, value of detail.state or a missing field, verdict): accepted operand neighbours.
_MISSING = object()
_ACCEPTED = [
    ("idle", "idle", False), ("idle", "busy", True), ("idle", 0, True), ("idle", _MISSING, False),
    (5, 5, False), (5, 5.0, False), (5, "5", True), (5, 6, True),
    (["idle", "busy"], "busy", False), (["idle", "busy"], "done", True),
    ([5, 6], 6, False), ([5, 6], 7, True),
    ([""], "", False), ([""], "idle", True),
    ({"prefix": "id"}, "idle", False), ({"prefix": "id"}, "busy", True),
]


def _envelope(ctx, state) -> str:
    detail = {} if state is _MISSING else {"state": state}
    return json.dumps({
        "id": "b3c2e9f1-7a64-4c0d-8e15-5d9a2f6b0c47", "version": "0",
        "detail-type": "Worker Changed", "source": "example.workers",
        "account": ctx.account, "time": "2024-03-09T12:00:00Z", "region": ctx.region,
        "resources": [], "detail": detail,
    })


def _pattern(matcher) -> str:
    return json.dumps({"detail": {"state": [matcher]}})


def _positive(operand) -> list:
    """The matcher list selecting exactly what ``anything-but`` with ``operand`` excludes."""
    return operand if isinstance(operand, list) else [operand]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """`anything-but` refuses a null, boolean or empty operand and a nested matcher it does not
    support, each with its parse position, while the legal neighbour of each evaluates and string,
    number, list and prefix operands give the negation of the positive match.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    ev = ctx.client("events")

    def verdict(matchers, state) -> bool:
        return ev.test_event_pattern(EventPattern=json.dumps({"detail": {"state": matchers}}),
                                     Event=_envelope(ctx, state))["Result"]

    wrong, not_negation = [], []
    for operand, state, want in _ACCEPTED:
        got = verdict([{"anything-but": operand}], state)
        shown = "<missing>" if state is _MISSING else state
        if got is not want:
            wrong.append((operand, shown, got))
        if state is not _MISSING and got is verdict(_positive(operand), state):
            not_negation.append((operand, shown, got))
    assert not wrong, f"anything-but verdicts differing from (operand, value, got): {wrong!r}"
    assert not not_negation, (
        f"(operand, value, verdict) where anything-but equals the positive match: {not_negation!r}"
    )

    for operand, token, reason, repeated, neighbour, held in _REFUSED:
        near = verdict([neighbour], "idle")
        assert near is held, (
            f"neighbour {neighbour!r} of refused anything-but {operand!r} answered {near!r} for "
            f"'idle', expected {held!r}"
        )
        body = _pattern({"anything-but": operand})
        column = body.index(token) + len(token) + 1
        where = f'\n at [Source: (String)"{body}"; line: 1, column: {column}]'
        tail = where + where if repeated else where
        expected = ("InvalidEventPatternException",
                    f"Event pattern is not valid. Reason: {reason}{tail}")
        got = _refusal(lambda b=body: ev.test_event_pattern(
            EventPattern=b, Event=_envelope(ctx, "idle")))
        assert got == expected, f"anything-but {operand!r} answered {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
