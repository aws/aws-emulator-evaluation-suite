"""describe-event-bus-name-over-1600-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-event-bus-name-over-1600-characters-rejected"
GROUP = "rejection"
SERVICES = ["events"]

_NAME_MAX = 1600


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
    """DescribeEventBus refuses a Name longer than 1600 characters with a validation error,
    while the bus's own name, its legal neighbour, resolves before and after the refusal.
    """
    events = ctx.client("events")
    bus = ctx.unique_name("sim2real-desclen-bus-")

    created = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    described = events.describe_event_bus(Name=bus)
    assert (described["Name"], described["Arn"]) == (bus, created["EventBusArn"]), (
        f"describing the new bus returned name {described['Name']!r} and an ARN "
        f"{'equal' if described['Arn'] == created['EventBusArn'] else 'different'} to CreateEventBus's"
    )

    over = bus + "x" * (_NAME_MAX + 1 - len(bus))
    got = _refusal(lambda: events.describe_event_bus(Name=over))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'name' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_NAME_MAX}",
    )
    assert got == expected, f"a {len(over)}-character Name gave {got!r}, expected {expected!r}"

    again = events.describe_event_bus(Name=bus)
    assert again["Arn"] == created["EventBusArn"], "the bus no longer resolves by its own name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
