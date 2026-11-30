"""list-rules-empty-name-prefix-rejected."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-rules-empty-name-prefix-rejected'
GROUP = 'validation'
SERVICES = ['events']

# AWS reports the two violated constraints in either order.
_PREFIX_MESSAGES = {
    "2 validation errors detected: "
    "Value '' at 'namePrefix' failed to satisfy constraint: Member must have length greater than or equal to 1; "
    "Value '' at 'namePrefix' failed to satisfy constraint: Member must satisfy regular expression pattern: [\\.\\-_A-Za-z0-9]+",
    "2 validation errors detected: "
    "Value '' at 'namePrefix' failed to satisfy constraint: Member must satisfy regular expression pattern: [\\.\\-_A-Za-z0-9]+; "
    "Value '' at 'namePrefix' failed to satisfy constraint: Member must have length greater than or equal to 1",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, quoting the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _rule_names(events, bus: str, **kwargs) -> list[str]:
    names, token = [], None
    while True:
        page = events.list_rules(EventBusName=bus, **kwargs, **({"NextToken": token} if token else {}))
        names += [r["Name"] for r in page["Rules"]]
        token = page.get("NextToken")
        if not token:
            return sorted(names)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListRules refuses an empty NamePrefix as both too short and off-pattern, naming the two
    violated constraints, while a one-character prefix still lists the bus's rule.
    """
    events = ctx.client("events")
    raw = ctx.client("events", config=Config(parameter_validation=False))
    bus = ctx.unique_name("sim2real-behav-evlr-bus-")
    rule = ctx.unique_name("sim2real-behav-evlr-rule-")

    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    events.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": ["sim2real.behav.list-prefix"]}),
        State="DISABLED",
    )
    ctx.on_cleanup(
        _teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )

    code, message = _refusal(lambda: raw.list_rules(EventBusName=bus, NamePrefix=""))
    assert code == "ValidationException", f"an empty NamePrefix was refused with {code!r}"
    assert message in _PREFIX_MESSAGES, f"refusal message was {message!r}"

    shortest = _rule_names(events, bus, NamePrefix=rule[:1])
    assert shortest == [rule], f"a one-character prefix listed {shortest!r}"
    full = _rule_names(events, bus, NamePrefix=rule)
    assert full == [rule], f"the full rule name as a prefix listed {full!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
