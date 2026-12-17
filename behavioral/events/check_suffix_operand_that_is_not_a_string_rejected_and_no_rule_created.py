"""suffix-operand-that-is-not-a-string-rejected-and-no-rule-created."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "suffix-operand-that-is-not-a-string-rejected-and-no-rule-created"
GROUP = "event-pattern-operands"
SERVICES = ["events"]

_OP = "suffix"
_FIELD = "fileName"

# (operand, reason AWS gives, characters past the operand's first character it reports)
_REFUSED = [
    (None, "suffix match pattern must be a string", 4),
    (True, "suffix match pattern must be a string", 4),
    ([".png"], "suffix match pattern must be a string", 1),
    ({}, "Suffix expression name not found", 2),
]

# event value of the field -> verdict of the legal operand ".png"
_VERDICTS = [
    ("photo.png", True),
    (".png", True),
    ("photo.PNG", False),
    ("photo.png.bak", False),
    (["notes.txt", "photo.png"], True),
    (None, False),
    (7, False),
]


def _pattern(operand) -> str:
    return json.dumps({"detail": {_FIELD: [{_OP: operand}]}})


def _event(ctx, detail) -> str:
    return json.dumps({
        "version": "0",
        "id": "a7e2c4d9-6f1b-4a3c-8e5d-2b9c0f1e3a7d",
        "detail-type": "ObjectUploaded",
        "source": "sim2real.storage",
        "account": ctx.account,
        "time": "2026-04-02T08:30:00Z",
        "region": ctx.region,
        "resources": [],
        "detail": detail,
    })


def _invalid(body: str, operand, reason: str, past: int) -> str:
    """The exact refusal text, with the 1-based column the parser stopped at in `body`."""
    begin = body.index(json.dumps(operand), body.index(f'"{_OP}":') + len(_OP) + 3)
    return (
        f"Event pattern is not valid. Reason: {reason}\n"
        f' at [Source: (String)"{body}"; line: 1, column: {begin + 1 + past}]'
    )


def _refused(call, if_accepted) -> tuple[str, str]:
    """Code and message of the ClientError `call` raises; on success, `if_accepted` then fail."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    if_accepted()
    raise AssertionError(f"expected a refusal, got a success: {out!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """A suffix operand of null, boolean, array or empty object is refused on PutRule and
    TestEventPattern with no rule left behind; the string operand matches only string endings.
    """
    ev = ctx.client("events")
    bus = ctx.unique_name("sim2real-sfx-")
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: ev.delete_event_bus(Name=bus))

    for n, (operand, reason, past) in enumerate(_REFUSED):
        body = _pattern(operand)
        rule = f"{bus}-bad{n}"
        expected = _invalid(body, operand, reason, past)

        code, msg = _refused(
            lambda: ev.put_rule(Name=rule, EventBusName=bus, EventPattern=body, State="DISABLED"),
            lambda r=rule: ctx.on_cleanup(lambda: ev.delete_rule(Name=r, EventBusName=bus)),
        )
        assert (code, msg) == ("InvalidEventPatternException", expected), (
            f"PutRule {body}: got {(code, msg)!r}, expected InvalidEventPatternException {expected!r}"
        )

        code, msg = _refused(lambda: ev.describe_rule(Name=rule, EventBusName=bus), lambda: None)
        assert code == "ResourceNotFoundException", f"the refused rule {rule!r} gave {code!r}"
        assert rule in msg, f"the refused rule {rule!r} reads back as {msg!r}"

        code, msg = _refused(
            lambda: ev.test_event_pattern(
                EventPattern=body, Event=_event(ctx, {_FIELD: "photo.png"})
            ),
            lambda: None,
        )
        assert (code, msg) == ("InvalidEventPatternException", expected), (
            f"TestEventPattern {body}: got {(code, msg)!r}, expected {expected!r}"
        )

    good = _pattern(".png")
    rule = f"{bus}-good"
    ev.put_rule(Name=rule, EventBusName=bus, EventPattern=good, State="DISABLED")
    ctx.on_cleanup(lambda: ev.delete_rule(Name=rule, EventBusName=bus))
    kept = ev.describe_rule(Name=rule, EventBusName=bus)["EventPattern"]
    assert json.loads(kept) == json.loads(good), f"stored pattern {kept!r} differs from {good!r}"

    got = {
        json.dumps(value): ev.test_event_pattern(
            EventPattern=kept, Event=_event(ctx, {_FIELD: value})
        )["Result"]
        for value, _ in _VERDICTS
    }
    want = {json.dumps(value): verdict for value, verdict in _VERDICTS}
    assert got == want, f"the stored suffix pattern decided {got!r}, expected {want!r}"

    # The object form is legal once it names equals-ignore-case, and then it folds case.
    folded = ev.test_event_pattern(
        EventPattern=_pattern({"equals-ignore-case": ".PnG"}),
        Event=_event(ctx, {_FIELD: "photo.png"}),
    )["Result"]
    assert folded is True, f"suffix with equals-ignore-case on a lower-case ending gave {folded!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
