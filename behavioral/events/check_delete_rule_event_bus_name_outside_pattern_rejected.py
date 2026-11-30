"""delete-rule-event-bus-name-outside-pattern-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-rule-event-bus-name-outside-pattern-rejected"
GROUP = "rejection"
SERVICES = ["events"]

_BUS_PATTERN = (
    "(arn:aws[\\w-]*:events:[a-z]+-[a-z]+-[\\w-]+:[0-9]{12}:event-bus\\/)?[/\\.\\-_A-Za-z0-9]+"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteRule refuses an EventBusName ARN whose account is not twelve digits and keeps the
    rule, while the bus's well-formed ARN deletes it.
    """
    events = ctx.client("events")
    bus = ctx.unique_name("sim2real-delpat-bus-")
    rule = ctx.unique_name("sim2real-delpat-rule-")

    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])[
        "EventBusArn"
    ]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    rule_arn = events.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": ["sim2real.delpat"]}),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )

    # The neighbour of the bus's own ARN with an eleven-digit account: the ':' after the
    # account no longer fits the optional ARN prefix, and ':' is not a legal name character.
    malformed = f"arn:aws:events:{ctx.region}:{ctx.account[:11]}:event-bus/{bus}"
    got = _refusal(lambda: events.delete_rule(Name=rule, EventBusName=malformed))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{malformed}' at 'eventBusName' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_BUS_PATTERN}",
    )
    assert got == expected, f"an EventBusName outside the pattern gave {got!r}, expected {expected!r}"

    kept = events.describe_rule(Name=rule, EventBusName=bus)
    assert (kept["Name"], kept["Arn"], kept["State"]) == (rule, rule_arn, "ENABLED"), (
        f"after the refused delete the rule reads as {kept['Name']!r} in state {kept['State']!r}"
    )

    events.delete_rule(Name=rule, EventBusName=bus_arn)
    got = _refusal(lambda: events.describe_rule(Name=rule, EventBusName=bus))
    expected = ("ResourceNotFoundException", f"Rule {rule} does not exist on EventBus {bus}.")
    assert got == expected, f"reading the rule deleted by bus ARN gave {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
