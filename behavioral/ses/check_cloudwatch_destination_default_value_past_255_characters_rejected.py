"""cloudwatch-destination-default-value-past-255-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudwatch-destination-default-value-past-255-characters-rejected"
GROUP = "configuration-sets"
SERVICES = ["ses"]

_LIMIT = 255
_DIMENSION = "tenant"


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


def _with_default(name, default):
    return {
        "Name": name,
        "Enabled": False,
        "MatchingEventTypes": ["bounce"],
        "CloudWatchDestination": {
            "DimensionConfigurations": [
                {
                    "DimensionName": _DIMENSION,
                    "DimensionValueSource": "emailHeader",
                    "DefaultDimensionValue": default,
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
    """A CloudWatch dimension default value of 255 characters is stored whole, and one of 256 is
    refused as InvalidParameterValue naming the 255 maximum, without adding a destination.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_CloudWatchDimensionConfiguration.html
    """
    ses = ctx.client("ses")
    cs = ctx.unique_name("sim2real-cwlen-")
    ses.create_configuration_set(ConfigurationSet={"Name": cs})
    ctx.on_cleanup(lambda n=cs: _drop_set(ses, n))

    at_limit = ("t-" * _LIMIT)[:_LIMIT]
    ses.create_configuration_set_event_destination(
        ConfigurationSetName=cs, EventDestination=_with_default("atlimit", at_limit)
    )
    kept = _destinations(ses, cs)["atlimit"]["CloudWatchDestination"]["DimensionConfigurations"][0]
    assert kept["DefaultDimensionValue"] == at_limit, (
        f"a {_LIMIT}-character default must be stored whole; read back "
        f"{len(kept['DefaultDimensionValue'])} characters"
    )

    past_limit = at_limit + "x"
    got = _refusal(
        lambda: ses.create_configuration_set_event_destination(
            ConfigurationSetName=cs, EventDestination=_with_default("pastlimit", past_limit)
        )
    )
    assert got == (
        "InvalidParameterValue",
        f"Default value <{past_limit}> for dimension <{_DIMENSION}> exceeds the maximum length <{_LIMIT}>.",
    ), f"{_LIMIT + 1}-character default: expected InvalidParameterValue with its message, got {got!r}"

    stored = _destinations(ses, cs)
    assert sorted(stored) == ["atlimit"], f"only the at-limit destination may exist: {sorted(stored)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
