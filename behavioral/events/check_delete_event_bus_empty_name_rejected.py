"""delete-event-bus-empty-name-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-event-bus-empty-name-rejected'
GROUP = 'validation'
SERVICES = ['events']

# AWS reports the two violated constraints in either order.
_NAME_MESSAGES = {
    "2 validation errors detected: "
    "Value '' at 'name' failed to satisfy constraint: Member must have length greater than or equal to 1; "
    "Value '' at 'name' failed to satisfy constraint: Member must satisfy regular expression pattern: [/\\.\\-_A-Za-z0-9]+",
    "2 validation errors detected: "
    "Value '' at 'name' failed to satisfy constraint: Member must satisfy regular expression pattern: [/\\.\\-_A-Za-z0-9]+; "
    "Value '' at 'name' failed to satisfy constraint: Member must have length greater than or equal to 1",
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteEventBus refuses an empty Name as both too short and off-pattern and deletes nothing;
    the same call naming the bus then removes it.
    """
    events = ctx.client("events")
    raw = ctx.client("events", config=Config(parameter_validation=False))
    bus = ctx.unique_name("sim2real-behav-evdb-")

    arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    code, message = _refusal(lambda: raw.delete_event_bus(Name=""))
    assert code == "ValidationException", f"an empty Name was refused with {code!r}"
    assert message in _NAME_MESSAGES, f"refusal message was {message!r}"

    kept = events.describe_event_bus(Name=bus)
    assert kept["Arn"] == arn, f"after the refused delete the bus described as {kept.get('Arn')!r}"

    events.delete_event_bus(Name=bus)
    code, message = _refusal(lambda: events.describe_event_bus(Name=bus))
    assert code == "ResourceNotFoundException", f"describing the deleted bus gave {code!r}"
    assert message == f"Event bus {bus} does not exist.", f"not-found message was {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
