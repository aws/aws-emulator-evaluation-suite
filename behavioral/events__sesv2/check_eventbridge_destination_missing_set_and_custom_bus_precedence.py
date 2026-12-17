"""eventbridge-destination-missing-set-and-custom-bus-precedence."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eventbridge-destination-missing-set-and-custom-bus-precedence"
GROUP = "configuration-set-event-destinations"
SERVICES = ["events", "sesv2"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags(
    "axis:precedence",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """An EventBridge destination naming both an absent configuration set and a custom event bus gets
    the bus's BadRequestException, not the set's NotFoundException; repairing both lets it succeed.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/monitoring-eventbridge.html
    """
    events = ctx.client("events")
    ses = ctx.client("sesv2")

    custom_bus = ctx.unique_name("sim2real-xsvc-bus-")
    custom_arn = events.create_event_bus(
        Name=custom_bus, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["EventBusArn"]
    ctx.on_cleanup(_teardown(
        lambda: events.delete_event_bus(Name=custom_bus), "ResourceNotFoundException"
    ))
    default_arn = events.describe_event_bus(Name="default")["Arn"]
    assert custom_arn.endswith(f":event-bus/{custom_bus}"), "CreateEventBus returned an ARN not naming the new bus"
    assert default_arn.endswith(":event-bus/default"), "DescribeEventBus returned an ARN not naming the default bus"
    assert custom_arn != default_arn, "the custom bus and the default bus share one ARN"

    config_set = ctx.unique_name("sim2real-xsvc-evcs-")
    name = "bridge-destination"

    def destination(bus_arn: str) -> dict:
        return {
            "Enabled": True,
            "MatchingEventTypes": ["BOUNCE"],
            "EventBridgeDestination": {"EventBusArn": bus_arn},
        }

    missing = ("NotFoundException", f"Configuration set <{config_set}> does not exist.")
    bus_refused = ("BadRequestException", "Invalid Event Bridge destination, must be default bus.")
    got = _refusal(lambda: ses.create_configuration_set_event_destination(
        ConfigurationSetName=config_set, EventDestinationName=name,
        EventDestination=destination(custom_arn),
    ))
    assert got == bus_refused, (
        f"absent set and custom bus together: expected {bus_refused!r}, got {got!r}"
    )
    read = _refusal(
        lambda: ses.get_configuration_set_event_destinations(ConfigurationSetName=config_set)
    )
    assert read == missing, f"the refused request left a readable configuration set: {read!r}"

    ses.create_configuration_set(
        ConfigurationSetName=config_set, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda: ses.delete_configuration_set(ConfigurationSetName=config_set), "NotFoundException"
    ))

    ses.create_configuration_set_event_destination(
        ConfigurationSetName=config_set, EventDestinationName=name,
        EventDestination=destination(default_arn),
    )
    stored = ses.get_configuration_set_event_destinations(
        ConfigurationSetName=config_set
    )["EventDestinations"]
    assert [(d["Name"], d["EventBridgeDestination"]["EventBusArn"]) for d in stored] == [
        (name, default_arn)
    ], f"with both inputs repaired the set holds {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
