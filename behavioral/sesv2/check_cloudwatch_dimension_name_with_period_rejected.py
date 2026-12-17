"""cloudwatch-dimension-name-with-period-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudwatch-dimension-name-with-period-rejected"
GROUP = "event-destinations"
SERVICES = ["sesv2"]

_DESTINATION = "sim2real-cw-metrics"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the update to be refused, but it succeeded: {result!r}")


def _cloudwatch_destination(dimension_name: str) -> dict:
    return {
        "Enabled": True,
        "MatchingEventTypes": ["SEND", "DELIVERY"],
        "CloudWatchDestination": {
            "DimensionConfigurations": [
                {
                    "DimensionName": dimension_name,
                    "DimensionValueSource": "MESSAGE_TAG",
                    "DefaultDimensionValue": "unset",
                }
            ]
        },
    }


def _dimension_names(sesv2, config_set: str) -> list[list[str]]:
    """The CloudWatch dimension names of the check's destination, as SES reads them back."""
    dests = sesv2.get_configuration_set_event_destinations(ConfigurationSetName=config_set)[
        "EventDestinations"
    ]
    return [
        [c["DimensionName"] for c in d["CloudWatchDestination"]["DimensionConfigurations"]]
        for d in dests
        if d["Name"] == _DESTINATION
    ]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A CloudWatch destination's dimension name holding a period is refused with
    BadRequestException and leaves the stored name as it was; letters, digits, _ and - are accepted.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/event-publishing-add-event-destination-cloudwatch.html
    """
    sesv2 = ctx.client("sesv2")
    config_set = ctx.unique_name("sim2real-behav-cwdim-")

    sesv2.create_configuration_set(
        ConfigurationSetName=config_set, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(
        _teardown(
            lambda: sesv2.delete_configuration_set(ConfigurationSetName=config_set),
            "NotFoundException",
        )
    )
    sesv2.create_configuration_set_event_destination(
        ConfigurationSetName=config_set,
        EventDestinationName=_DESTINATION,
        EventDestination=_cloudwatch_destination("campaign"),
    )

    # Legal neighbour: every character class the rule admits, in one name.
    legal = "Campaign_id-2"
    sesv2.update_configuration_set_event_destination(
        ConfigurationSetName=config_set,
        EventDestinationName=_DESTINATION,
        EventDestination=_cloudwatch_destination(legal),
    )
    after_legal = _dimension_names(sesv2, config_set)
    assert after_legal == [[legal]], (
        f"the accepted update must store dimension name {legal!r}; read back {after_legal!r}"
    )

    illegal = "campaign.id"
    got = _refusal(
        lambda: sesv2.update_configuration_set_event_destination(
            ConfigurationSetName=config_set,
            EventDestinationName=_DESTINATION,
            EventDestination=_cloudwatch_destination(illegal),
        )
    )
    expected = (
        "BadRequestException",
        f'Invalid dimension name <{illegal}>: only alphanumeric ASCII characters, "_", and "-" '
        "are allowed.",
    )
    assert got == expected, (
        f"a dimension name with a period must be refused as {expected!r}; got {got!r}"
    )

    after_refusal = _dimension_names(sesv2, config_set)
    assert after_refusal == [[legal]], (
        f"the refused update must leave dimension name {legal!r} stored; read back "
        f"{after_refusal!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
