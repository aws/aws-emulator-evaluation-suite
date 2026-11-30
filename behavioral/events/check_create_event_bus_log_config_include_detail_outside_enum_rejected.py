"""create-event-bus-log-config-include-detail-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-bus-log-config-include-detail-outside-enum-rejected"
GROUP = "event-bus-logging"
SERVICES = ["events"]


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
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateEventBus refuses a LogConfig.IncludeDetail outside NONE and FULL and creates no bus;
    the same name with FULL then creates a bus whose LogConfig reads back as sent.
    """
    events = ctx.client("events")
    name = ctx.unique_name("sim2real-detail-bus-")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    # Registered first: a target that wrongly accepts the refused create still gets its bus removed.
    ctx.on_cleanup(
        _teardown(lambda: events.delete_event_bus(Name=name), "ResourceNotFoundException")
    )
    code, message = _refusal(
        lambda: events.create_event_bus(
            Name=name, LogConfig={"IncludeDetail": "PARTIAL", "Level": "ERROR"}, Tags=tag_list
        )
    )
    expected = (
        "1 validation error detected: Value 'PARTIAL' at 'logConfig.includeDetail' failed to "
        "satisfy constraint: Member must satisfy enum value set: [FULL, NONE]"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"IncludeDetail PARTIAL gave {(code, message)!r}, expected ValidationException {expected!r}"
    )

    missing = _refusal(lambda: events.describe_event_bus(Name=name))
    assert missing == ("ResourceNotFoundException", f"Event bus {name} does not exist."), (
        f"describing the refused bus gave {missing!r}"
    )

    created = events.create_event_bus(
        Name=name, LogConfig={"IncludeDetail": "FULL", "Level": "ERROR"}, Tags=tag_list
    )
    assert created["EventBusArn"] == f"arn:aws:events:{ctx.region}:{ctx.account}:event-bus/{name}", (
        "the legal create returned an ARN that is not this bus in this account and region"
    )
    described = events.describe_event_bus(Name=name)
    assert described["Name"] == name, f"DescribeEventBus named {described['Name']!r}"
    assert described.get("LogConfig") == {"IncludeDetail": "FULL", "Level": "ERROR"}, (
        f"the stored LogConfig is {described.get('LogConfig')!r}, expected FULL at ERROR"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
