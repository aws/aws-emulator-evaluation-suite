"""prefix-operand-that-is-not-a-string-rejected-and-no-rule-created."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prefix-operand-that-is-not-a-string-rejected-and-no-rule-created"
GROUP = "event-pattern-operands"
SERVICES = ["events"]

_OP = "prefix"
_FIELD = "region"
_NOT_STRING = "prefix match pattern must be a string"

# Each refused operand, the reason, and how far past its first character the parser points.
_REFUSED = [
    (10, _NOT_STRING, 2),
    (None, _NOT_STRING, 4),
    (False, _NOT_STRING, 5),
    (["us-"], _NOT_STRING, 1),
    ({}, "Prefix expression name not found", 2),
]

# Values of the field and whether the string operand "us-" matches them.
_VERDICTS = [
    ("us-west-2", True),
    ("us-", True),
    ("US-WEST-2", False),
    ("eu-us-1", False),
    (["eu-west-1", "us-east-1"], True),
    (None, False),
]


def _pattern(operand) -> str:
    return json.dumps({"detail": {_FIELD: [{_OP: operand}]}})


def _event(ctx, detail) -> str:
    return json.dumps({
        "version": "0",
        "id": "3e9b1d70-8c4a-4f2e-b6d1-7a5c9e0f2b48",
        "detail-type": "SiteRegistered",
        "source": "sim2real.sites",
        "account": ctx.account,
        "time": "2026-05-03T16:45:00Z",
        "region": ctx.region,
        "resources": [],
        "detail": detail,
    })


def _message(body: str, operand, reason: str, past: int) -> str:
    """InvalidEventPatternException's message for `body`, column counted from 1."""
    at = body.index(json.dumps(operand), body.index(f'"{_OP}": ') + len(_OP) + 4)
    return (
        f"Event pattern is not valid. Reason: {reason}\n"
        f' at [Source: (String)"{body}"; line: 1, column: {at + 1 + past}]'
    )


def _refusal_of(call, accepted) -> tuple[str, str]:
    """The error code and message `call` is refused with; a success calls `accepted` and fails."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    accepted()
    raise AssertionError(f"the call should have been refused but returned {resp!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """A prefix operand that is a number, null, boolean, array or empty object is refused by PutRule
    and TestEventPattern and leaves no rule; the string operand matches string starts only.
    """
    ev = ctx.client("events")
    bus = ctx.unique_name("sim2real-pfx-")
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: ev.delete_event_bus(Name=bus))

    for k, (operand, reason, past) in enumerate(_REFUSED):
        body = _pattern(operand)
        rule = f"{bus}-x{k}"
        text = _message(body, operand, reason, past)

        got = _refusal_of(
            lambda: ev.put_rule(Name=rule, EventBusName=bus, EventPattern=body, State="DISABLED"),
            lambda r=rule: ctx.on_cleanup(lambda: ev.delete_rule(Name=r, EventBusName=bus)),
        )
        assert got == ("InvalidEventPatternException", text), (
            f"PutRule of {body} answered {got!r}; expected InvalidEventPatternException {text!r}"
        )

        code, msg = _refusal_of(
            lambda: ev.describe_rule(Name=rule, EventBusName=bus), lambda: None
        )
        assert code == "ResourceNotFoundException", f"refused rule {rule!r} gave {code!r}"
        assert rule in msg, f"a rule {rule!r} whose PutRule was refused reads back as {msg!r}"

        got = _refusal_of(
            lambda: ev.test_event_pattern(EventPattern=body, Event=_event(ctx, {_FIELD: "us-west-2"})),
            lambda: None,
        )
        assert got == ("InvalidEventPatternException", text), (
            f"TestEventPattern of {body} answered {got!r}; expected {text!r}"
        )

    good = _pattern("us-")
    rule = f"{bus}-ok"
    ev.put_rule(Name=rule, EventBusName=bus, EventPattern=good, State="DISABLED")
    ctx.on_cleanup(lambda: ev.delete_rule(Name=rule, EventBusName=bus))
    held = ev.describe_rule(Name=rule, EventBusName=bus)["EventPattern"]
    assert json.loads(held) == json.loads(good), f"the rule holds {held!r}, not {good!r}"

    decided = {}
    for value, _ in _VERDICTS:
        decided[json.dumps(value)] = ev.test_event_pattern(
            EventPattern=held, Event=_event(ctx, {_FIELD: value})
        )["Result"]
    expected = {json.dumps(value): verdict for value, verdict in _VERDICTS}
    assert decided == expected, f"the stored prefix pattern decided {decided!r}, expected {expected!r}"

    # A string operand spelling digits never matches a JSON number that starts with them.
    digits = ev.test_event_pattern(
        EventPattern=_pattern("12"), Event=_event(ctx, {_FIELD: 123})
    )["Result"]
    assert digits is False, f'prefix "12" against the number 123 gave {digits!r}'


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
