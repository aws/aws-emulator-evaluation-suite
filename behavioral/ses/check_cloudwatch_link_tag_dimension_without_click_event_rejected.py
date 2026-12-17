"""cloudwatch-link-tag-dimension-without-click-event-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudwatch-link-tag-dimension-without-click-event-rejected"
GROUP = "configuration-sets"
SERVICES = ["ses"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_set(ses, name):
    try:
        ses.delete_configuration_set(ConfigurationSetName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ConfigurationSetDoesNotExist":
            raise


def _link_tag_destination(name, events):
    return {
        "Name": name,
        "Enabled": True,
        "MatchingEventTypes": events,
        "CloudWatchDestination": {
            "DimensionConfigurations": [
                {
                    "DimensionName": "cta",
                    "DimensionValueSource": "linkTag",
                    "DefaultDimensionValue": "none",
                }
            ]
        },
    }


def _destinations(ses, cs):
    got = ses.describe_configuration_set(
        ConfigurationSetName=cs, ConfigurationSetAttributeNames=["eventDestinations"]
    )
    return {d["Name"]: d for d in got.get("EventDestinations", [])}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudWatch destination whose dimension takes its value from a link tag must match click
    events: without click it is refused as InvalidCloudWatchDestination; adding click is accepted.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_CloudWatchDimensionConfiguration.html
    """
    ses = ctx.client("ses")
    cs = ctx.unique_name("sim2real-cwlink-")
    ses.create_configuration_set(ConfigurationSet={"Name": cs})
    ctx.on_cleanup(lambda n=cs: _drop_set(ses, n))

    without_click = _link_tag_destination("noclick", ["send", "open"])
    got = _refusal(
        lambda: ses.create_configuration_set_event_destination(
            ConfigurationSetName=cs, EventDestination=without_click
        )
    )
    assert got == (
        "InvalidCloudWatchDestination",
        "Click event type must be specified for a link tag dimension",
    ), f"link tag without click: expected InvalidCloudWatchDestination with its message, got {got!r}"
    assert "noclick" not in _destinations(ses, cs), "the refused destination was stored"

    with_click = _link_tag_destination("withclick", ["send", "open", "click"])
    ses.create_configuration_set_event_destination(ConfigurationSetName=cs, EventDestination=with_click)
    stored = _destinations(ses, cs)
    assert sorted(stored) == ["withclick"], f"only the click destination should exist: {sorted(stored)!r}"
    entry = stored["withclick"]
    assert sorted(entry["MatchingEventTypes"]) == ["click", "open", "send"], (
        f"stored event types differ from what was sent: {entry['MatchingEventTypes']!r}"
    )
    dims = entry["CloudWatchDestination"]["DimensionConfigurations"]
    assert dims == with_click["CloudWatchDestination"]["DimensionConfigurations"], (
        f"stored link tag dimension differs from what was sent: {dims!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
