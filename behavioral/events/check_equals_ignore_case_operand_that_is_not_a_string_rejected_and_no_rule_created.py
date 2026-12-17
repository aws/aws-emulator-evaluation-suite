"""equals-ignore-case-operand-that-is-not-a-string-rejected-and-no-rule-created."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "equals-ignore-case-operand-that-is-not-a-string-rejected-and-no-rule-created"
GROUP = "event-pattern-operands"
SERVICES = ["events"]

_OP = "equals-ignore-case"
_FIELD = "customer"
_REASON = "equals-ignore-case match pattern must be a string"

# (operand, characters past the operand's first character where the parser reports the error)
_REFUSED = [
    (None, 4),
    (True, 4),
    (["ada", "lin"], 1),
    ({"prefix": "ad"}, 1),
]

# event value of the field -> verdict of the legal string operand "AdA"
_VERDICTS = [
    ("ada", True),
    ("ADA", True),
    ("adam", False),
    (["lin", "aDa"], True),
    (None, False),
    ({"name": "ada"}, False),
]


def _pattern(operand) -> str:
    return json.dumps({"detail": {_FIELD: [{_OP: operand}]}})


def _event(ctx, detail) -> str:
    return json.dumps({
        "version": "0",
        "id": "5c0f7a1e-3b2d-4e8f-9a6c-0d1e2f3a4b5c",
        "detail-type": "CustomerUpdated",
        "source": "sim2real.crm",
        "account": ctx.account,
        "time": "2026-03-01T12:00:00Z",
        "region": ctx.region,
        "resources": [],
        "detail": detail,
    })


def _expected_message(body: str, operand, past: int) -> str:
    """The InvalidEventPatternException text, carrying the parser's 1-based column in `body`."""
    start = body.index(json.dumps(operand), body.index(f'"{_OP}"') + len(_OP) + 2)
    return (
        f"Event pattern is not valid. Reason: {_REASON}\n"
        f' at [Source: (String)"{body}"; line: 1, column: {start + 1 + past}]'
    )


def _refusal(call, on_success) -> tuple[str, str]:
    """(code, message) of the error `call` raises; a success runs `on_success` and fails."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    on_success()
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """An equals-ignore-case operand of null, boolean, array or object is refused by PutRule and
    TestEventPattern and creates no rule, while the string operand stores and folds case.
    """
    ev = ctx.client("events")
    bus = ctx.unique_name("sim2real-eic-")
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: ev.delete_event_bus(Name=bus))

    for i, (operand, past) in enumerate(_REFUSED):
        body = _pattern(operand)
        name = f"{bus}-r{i}"
        want = _expected_message(body, operand, past)

        code, msg = _refusal(
            lambda: ev.put_rule(Name=name, EventBusName=bus, EventPattern=body, State="DISABLED"),
            lambda n=name: ctx.on_cleanup(lambda: ev.delete_rule(Name=n, EventBusName=bus)),
        )
        assert code == "InvalidEventPatternException", f"PutRule with {body} gave code {code!r}"
        assert msg == want, f"PutRule with {body} gave message {msg!r}, expected {want!r}"

        code, msg = _refusal(lambda: ev.describe_rule(Name=name, EventBusName=bus), lambda: None)
        assert code == "ResourceNotFoundException", (
            f"after the refused PutRule, DescribeRule {name!r} gave {code!r}"
        )
        assert name in msg, f"DescribeRule of the refused rule said {msg!r}, not naming it"

        code, msg = _refusal(
            lambda: ev.test_event_pattern(EventPattern=body, Event=_event(ctx, {_FIELD: "ada"})),
            lambda: None,
        )
        assert code == "InvalidEventPatternException", (
            f"TestEventPattern with {body} gave code {code!r}"
        )
        assert msg == want, f"TestEventPattern with {body} gave {msg!r}, expected {want!r}"

    # The legal neighbour: the same operator with a string operand.
    legal = _pattern("AdA")
    name = f"{bus}-ok"
    ev.put_rule(Name=name, EventBusName=bus, EventPattern=legal, State="DISABLED")
    ctx.on_cleanup(lambda: ev.delete_rule(Name=name, EventBusName=bus))
    stored = ev.describe_rule(Name=name, EventBusName=bus)["EventPattern"]
    assert json.loads(stored) == json.loads(legal), f"the rule stored {stored!r}, sent {legal!r}"

    seen = {}
    for value, _ in _VERDICTS:
        res = ev.test_event_pattern(EventPattern=stored, Event=_event(ctx, {_FIELD: value}))
        seen[json.dumps(value)] = res["Result"]
    want_verdicts = {json.dumps(v): w for v, w in _VERDICTS}
    assert seen == want_verdicts, f"verdicts of the stored pattern were {seen!r}, expected {want_verdicts!r}"

    # A string operand that spells a number does not match the number itself.
    res = ev.test_event_pattern(EventPattern=_pattern("42"), Event=_event(ctx, {_FIELD: 42}))
    assert res["Result"] is False, f'operand "42" against the number 42 gave {res["Result"]!r}'


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
