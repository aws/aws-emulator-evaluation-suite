"""delete-rule-event-bus-name-over-1600-characters-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-rule-event-bus-name-over-1600-characters-rejected"
GROUP = "rules"
SERVICES = ["events"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_MAX_BUS_NAME = 1600


def _refusal(call):
    """The (code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused, yet it returned {out!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteRule refuses an EventBusName longer than 1600 characters and keeps the rule; the
    bus's ARN form, inside the bound, then deletes it.
    """
    ev = ctx.client("events")
    bus = ctx.unique_name("sim2real-drl-bus-")
    ev.create_event_bus(Name=bus, Tags=_TAGS)
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    rule = ctx.unique_name("sim2real-drl-rule-")
    ev.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": ["sim2real.delete-rule-length"]}),
        State="DISABLED",
        Tags=_TAGS,
    )
    ctx.on_cleanup(
        _teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )

    over = "b" * (_MAX_BUS_NAME + 1)
    got = _refusal(lambda: ev.delete_rule(Name=rule, EventBusName=over))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'eventBusName' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_MAX_BUS_NAME}",
    )
    assert got == want, f"a {len(over)}-character EventBusName answered {got!r}, expected {want!r}"

    kept = ev.describe_rule(Name=rule, EventBusName=bus)
    assert kept["Name"] == rule, f"the rule read back as {kept.get('Name')!r} after the refusal"

    # The legal neighbour: the bus's ARN form, well inside the bound, deletes the rule.
    bus_arn = ev.describe_event_bus(Name=bus)["Arn"]
    ev.delete_rule(Name=rule, EventBusName=bus_arn)
    gone = _refusal(lambda: ev.describe_rule(Name=rule, EventBusName=bus))
    want_gone = ("ResourceNotFoundException", f"Rule {rule} does not exist on EventBus {bus}.")
    assert gone == want_gone, f"DescribeRule after the delete answered {gone!r}, expected {want_gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
