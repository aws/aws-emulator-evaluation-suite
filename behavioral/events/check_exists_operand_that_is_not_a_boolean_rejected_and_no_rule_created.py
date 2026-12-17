"""exists-operand-that-is-not-a-boolean-rejected-and-no-rule-created."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "exists-operand-that-is-not-a-boolean-rejected-and-no-rule-created"
GROUP = "event-pattern-operands"
SERVICES = ["events"]

_OP = "exists"
_FIELD = "coupon"
_REASON = "exists match pattern must be either true or false."

# refused operand, and the step from its first character to the reported column
_REFUSED = [
    (None, 4),
    (1, 1),
    (0, 1),
    ([True], 1),
    ({}, 1),
]

# detail of the event -> verdict of {"exists": true}; {"exists": false} decides the opposite
_PRESENCE = [
    ({_FIELD: "SPRING"}, True),
    ({_FIELD: 0}, True),
    ({_FIELD: None}, True),
    ({_FIELD: ["a"]}, True),
    ({_FIELD: []}, False),
    ({_FIELD: {"code": "SPRING"}}, False),
    ({"other": "SPRING"}, False),
]


def _pattern(operand) -> str:
    return json.dumps({"detail": {_FIELD: [{_OP: operand}]}})


def _event(ctx, detail) -> str:
    return json.dumps({
        "version": "0",
        "id": "e4b7c2a1-9d3f-4c6e-8b5a-1f0e2d3c4b6a",
        "detail-type": "CheckoutCompleted",
        "source": "sim2real.shop",
        "account": ctx.account,
        "time": "2026-07-05T10:05:00Z",
        "region": ctx.region,
        "resources": [],
        "detail": detail,
    })


def _says(body: str, operand, past: int) -> str:
    """What AWS says of `body`, with the 1-based parser column after the operand's start."""
    pos = body.index(json.dumps(operand), body.index(f'"{_OP}"') + len(_OP) + 2)
    return (
        f"Event pattern is not valid. Reason: {_REASON}\n"
        f' at [Source: (String)"{body}"; line: 1, column: {pos + 1 + past}]'
    )


def _refusal(call, accepted) -> tuple[str, str]:
    """(code, message) of the refusal; a call that succeeds runs `accepted` and fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    accepted()
    raise AssertionError(f"expected the request to be refused; it returned {reply!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """An exists operand of null, 1, 0, an array or an object is refused by PutRule and
    TestEventPattern with no rule created; the boolean operands split events by leaf presence.
    """
    ev = ctx.client("events")
    bus = ctx.unique_name("sim2real-exs-")
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: ev.delete_event_bus(Name=bus))

    for j, (operand, past) in enumerate(_REFUSED):
        body = _pattern(operand)
        rule = f"{bus}-bad{j}"
        said = _says(body, operand, past)

        code, msg = _refusal(
            lambda: ev.put_rule(Name=rule, EventBusName=bus, EventPattern=body, State="DISABLED"),
            lambda r=rule: ctx.on_cleanup(lambda: ev.delete_rule(Name=r, EventBusName=bus)),
        )
        assert code == "InvalidEventPatternException", f"PutRule {body} gave {code!r}"
        assert msg == said, f"PutRule {body} said {msg!r}; expected {said!r}"

        code, msg = _refusal(
            lambda: ev.describe_rule(Name=rule, EventBusName=bus), lambda: None
        )
        assert code == "ResourceNotFoundException", f"rule {rule!r} refused at PutRule gave {code!r}"
        assert rule in msg, f"rule {rule!r}, refused at PutRule, reads back as {msg!r}"

        code, msg = _refusal(
            lambda: ev.test_event_pattern(EventPattern=body, Event=_event(ctx, {_FIELD: "SPRING"})),
            lambda: None,
        )
        assert code == "InvalidEventPatternException", f"TestEventPattern {body} gave {code!r}"
        assert msg == said, f"TestEventPattern {body} said {msg!r}; expected {said!r}"

    stored = {}
    for flag in (True, False):
        body = _pattern(flag)
        rule = f"{bus}-{str(flag).lower()}"
        ev.put_rule(Name=rule, EventBusName=bus, EventPattern=body, State="DISABLED")
        ctx.on_cleanup(lambda r=rule: ev.delete_rule(Name=r, EventBusName=bus))
        stored[flag] = ev.describe_rule(Name=rule, EventBusName=bus)["EventPattern"]
        assert json.loads(stored[flag]) == json.loads(body), (
            f"rule {rule!r} stored {stored[flag]!r}, sent {body!r}"
        )

    for detail, present in _PRESENCE:
        event = _event(ctx, detail)
        yes = ev.test_event_pattern(EventPattern=stored[True], Event=event)["Result"]
        no = ev.test_event_pattern(EventPattern=stored[False], Event=event)["Result"]
        assert (yes, no) == (present, not present), (
            f"detail {detail!r}: exists true/false gave {(yes, no)!r}, expected {(present, not present)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
