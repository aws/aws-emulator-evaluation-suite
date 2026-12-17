"""eventbridge-destination-needs-existing-configuration-set-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eventbridge-destination-needs-existing-configuration-set-rejected"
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


def _bridge_destinations(ses, config_set: str) -> dict:
    listed = ses.get_configuration_set_event_destinations(ConfigurationSetName=config_set)
    return {
        d["Name"]: d for d in listed["EventDestinations"] if "EventBridgeDestination" in d
    }


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """An EventBridge event destination lives only inside a configuration set: naming an absent one
    is refused with NotFoundException and stores nothing; the same request succeeds once it exists.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/event-publishing-add-event-destination-eventbridge.html
    """
    events = ctx.client("events")
    ses = ctx.client("sesv2")

    bus = events.describe_event_bus(Name="default")
    bus_arn = bus["Arn"]
    assert bus["Name"] == "default", f"DescribeEventBus(default) answered the bus {bus['Name']!r}"
    assert bus_arn.endswith(":event-bus/default"), f"default bus ARN has the form {bus_arn!r}"

    config_set = ctx.unique_name("sim2real-xsvc-evcs-")
    destination_name = "bridge-to-default-bus"
    destination = {
        "Enabled": True,
        "MatchingEventTypes": ["SEND", "DELIVERY"],
        "EventBridgeDestination": {"EventBusArn": bus_arn},
    }
    missing = (
        "NotFoundException",
        f"Configuration set <{config_set}> does not exist.",
    )

    got = _refusal(lambda: ses.create_configuration_set_event_destination(
        ConfigurationSetName=config_set,
        EventDestinationName=destination_name,
        EventDestination=destination,
    ))
    assert got == missing, f"destination on an absent configuration set: expected {missing!r}, got {got!r}"

    got_read = _refusal(
        lambda: ses.get_configuration_set_event_destinations(ConfigurationSetName=config_set)
    )
    assert got_read == missing, (
        f"reading destinations of the absent configuration set: expected {missing!r}, got {got_read!r}"
    )

    ses.create_configuration_set(
        ConfigurationSetName=config_set, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda: ses.delete_configuration_set(ConfigurationSetName=config_set), "NotFoundException"
    ))

    # An empty set omits EventDestinations; the default feeds an assertion of absence only.
    before = ses.get_configuration_set_event_destinations(
        ConfigurationSetName=config_set
    ).get("EventDestinations", [])
    assert before == [], f"a new configuration set already holds destinations: {before!r}"

    ses.create_configuration_set_event_destination(
        ConfigurationSetName=config_set,
        EventDestinationName=destination_name,
        EventDestination=destination,
    )
    after = _bridge_destinations(ses, config_set)
    assert set(after) == {destination_name}, (
        f"after the identical request on the existing set, EventBridge destinations are {sorted(after)!r}"
    )
    stored = after[destination_name]
    assert stored["EventBridgeDestination"]["EventBusArn"] == bus_arn, (
        f"stored destination targets {stored['EventBridgeDestination']!r}, not the default bus"
    )
    assert sorted(stored["MatchingEventTypes"]) == ["DELIVERY", "SEND"], (
        f"stored destination matches {stored['MatchingEventTypes']!r}"
    )
    assert stored["Enabled"] is True, f"stored destination Enabled is {stored['Enabled']!r}"

    ses.delete_configuration_set(ConfigurationSetName=config_set)
    gone = _refusal(
        lambda: ses.get_configuration_set_event_destinations(ConfigurationSetName=config_set)
    )
    assert gone == missing, (
        f"destinations of the deleted configuration set: expected {missing!r}, got {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
