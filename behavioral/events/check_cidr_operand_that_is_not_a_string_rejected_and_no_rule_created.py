"""cidr-operand-that-is-not-a-string-rejected-and-no-rule-created."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cidr-operand-that-is-not-a-string-rejected-and-no-rule-created"
GROUP = "event-pattern-operands"
SERVICES = ["events"]

_OP = "cidr"
_FIELD = "sourceIp"
# AWS words a non-string cidr operand with the prefix matcher's reason.
_REASON = "prefix match pattern must be a string"

# operand, then the offset from its first character to the column the parser reports
_REFUSED = [
    (None, 4),
    (True, 4),
    (24, 2),
    (["10.1.0.0/16"], 1),
    ({}, 1),
]

# field value -> whether the string block "10.1.0.0/16" admits it
_VERDICTS = [
    ("10.1.200.3", True),
    ("10.2.0.1", False),
    (["192.0.2.1", "10.1.0.9"], True),
    ("ten.one", False),
    (None, False),
]


def _pattern(operand) -> str:
    return json.dumps({"detail": {_FIELD: [{_OP: operand}]}})


def _event(ctx, detail) -> str:
    return json.dumps({
        "version": "0",
        "id": "c18f5a3b-2d6e-4b9a-a0f7-6e4d3c2b1a09",
        "detail-type": "ConnectionOpened",
        "source": "sim2real.network",
        "account": ctx.account,
        "time": "2026-06-04T21:15:00Z",
        "region": ctx.region,
        "resources": [],
        "detail": detail,
    })


def _refusal_text(body: str, operand, past: int) -> str:
    """The refusal message for `body`, ending in the parser's 1-based column."""
    first = body.index(json.dumps(operand), body.index(f'"{_OP}"') + len(_OP) + 2)
    return (
        f"Event pattern is not valid. Reason: {_REASON}\n"
        f' at [Source: (String)"{body}"; line: 1, column: {first + 1 + past}]'
    )


def _error_of(call, when_accepted) -> tuple[str, str]:
    """`call`'s ClientError as (code, message); an accepted call runs `when_accepted` and fails."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    when_accepted()
    raise AssertionError(f"the request was accepted where a refusal was expected: {answer!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """A cidr operand of null, boolean, number, array or object is refused by PutRule and
    TestEventPattern and makes no rule; the string block admits only addresses inside it.
    """
    ev = ctx.client("events")
    bus = ctx.unique_name("sim2real-cidr-")
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: ev.delete_event_bus(Name=bus))

    for idx, (operand, past) in enumerate(_REFUSED):
        body = _pattern(operand)
        rule = f"{bus}-n{idx}"
        text = _refusal_text(body, operand, past)

        code, msg = _error_of(
            lambda: ev.put_rule(Name=rule, EventBusName=bus, EventPattern=body, State="DISABLED"),
            lambda r=rule: ctx.on_cleanup(lambda: ev.delete_rule(Name=r, EventBusName=bus)),
        )
        assert code == "InvalidEventPatternException", f"PutRule of {body} was refused with {code!r}"
        assert msg == text, f"PutRule of {body} said {msg!r}; expected {text!r}"

        code, msg = _error_of(lambda: ev.describe_rule(Name=rule, EventBusName=bus), lambda: None)
        assert code == "ResourceNotFoundException", f"rule {rule!r} after its refusal: {code!r}"
        assert rule in msg, f"reading the refused rule {rule!r} said {msg!r}, not naming it"

        code, msg = _error_of(
            lambda: ev.test_event_pattern(EventPattern=body, Event=_event(ctx, {_FIELD: "10.1.0.1"})),
            lambda: None,
        )
        assert code == "InvalidEventPatternException", f"TestEventPattern of {body} gave {code!r}"
        assert msg == text, f"TestEventPattern of {body} said {msg!r}; expected {text!r}"

    block = _pattern("10.1.0.0/16")
    rule = f"{bus}-block"
    ev.put_rule(Name=rule, EventBusName=bus, EventPattern=block, State="DISABLED")
    ctx.on_cleanup(lambda: ev.delete_rule(Name=rule, EventBusName=bus))
    saved = ev.describe_rule(Name=rule, EventBusName=bus)["EventPattern"]
    assert json.loads(saved) == json.loads(block), f"the rule saved {saved!r}, not {block!r}"

    verdicts = {
        json.dumps(v): ev.test_event_pattern(EventPattern=saved, Event=_event(ctx, {_FIELD: v}))["Result"]
        for v, _ in _VERDICTS
    }
    wanted = {json.dumps(v): w for v, w in _VERDICTS}
    assert verdicts == wanted, f"the saved cidr pattern decided {verdicts!r}, expected {wanted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
