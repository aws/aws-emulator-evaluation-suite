"""delete-rule-name-outside-pattern-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-rule-name-outside-pattern-rejected"
GROUP = "rules"
SERVICES = ["events"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_NAME_PATTERN = "[\\.\\-_A-Za-z0-9]+"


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
    """DeleteRule refuses a name with a character outside letters, digits, '.', '-' and '_' and
    keeps the rule; the same name with only permitted characters then deletes it.
    """
    ev = ctx.client("events")
    bus = ctx.unique_name("sim2real-drn-bus-")
    ev.create_event_bus(Name=bus, Tags=_TAGS)
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    # The legal name uses every punctuation mark the pattern permits.
    rule = ctx.unique_name("sim2real-drn.rule_")
    ev.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": ["sim2real.delete-rule-name"]}),
        State="DISABLED",
        Tags=_TAGS,
    )
    ctx.on_cleanup(
        _teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )

    bad = f"{rule}#1"
    got = _refusal(lambda: ev.delete_rule(Name=bad, EventBusName=bus))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{bad}' at 'name' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_NAME_PATTERN}",
    )
    assert got == want, f"DeleteRule with a '#' in the name answered {got!r}, expected {want!r}"

    kept = ev.describe_rule(Name=rule, EventBusName=bus)
    assert (kept["Name"], kept["State"]) == (rule, "DISABLED"), (
        f"after the refused delete the rule reads {kept.get('Name')!r} / {kept.get('State')!r}, "
        "expected it unchanged and DISABLED"
    )

    ev.delete_rule(Name=rule, EventBusName=bus)
    gone = _refusal(lambda: ev.describe_rule(Name=rule, EventBusName=bus))
    want_gone = ("ResourceNotFoundException", f"Rule {rule} does not exist on EventBus {bus}.")
    assert gone == want_gone, f"DescribeRule after the delete answered {gone!r}, expected {want_gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
