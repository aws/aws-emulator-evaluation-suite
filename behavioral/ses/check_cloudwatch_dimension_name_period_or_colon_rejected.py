"""cloudwatch-dimension-name-period-or-colon-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudwatch-dimension-name-period-or-colon-rejected"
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


def _destination(name, dimension, default):
    return {
        "Name": name,
        "Enabled": True,
        "MatchingEventTypes": ["send", "delivery"],
        "CloudWatchDestination": {
            "DimensionConfigurations": [
                {
                    "DimensionName": dimension,
                    "DimensionValueSource": "messageTag",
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
    """A custom CloudWatch dimension name holding a period or a colon is refused as
    InvalidParameterValue and stores nothing; letters, digits, "_" and "-" are accepted.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_CloudWatchDimensionConfiguration.html
    """
    ses = ctx.client("ses")
    cs = ctx.unique_name("sim2real-cwdim-")
    ses.create_configuration_set(ConfigurationSet={"Name": cs})
    ctx.on_cleanup(lambda n=cs: _drop_set(ses, n))

    for dest, refused_name in (("periodname", "order.campaign"), ("colonname", "order:campaign")):
        bad = _destination(dest, refused_name, "fallback")
        got = _refusal(
            lambda b=bad: ses.create_configuration_set_event_destination(ConfigurationSetName=cs, EventDestination=b)
        )
        assert got == (
            "InvalidParameterValue",
            f'Invalid dimension name <{refused_name}>: only alphanumeric ASCII characters, "_", and "-" are allowed.',
        ), f"DimensionName {refused_name!r}: expected InvalidParameterValue with its message, got {got!r}"

    after_refusals = _destinations(ses, cs)
    assert not after_refusals, f"refused destinations were stored: {sorted(after_refusals)!r}"

    good = _destination("plainname", "order_campaign-2", "spring.sale@v2")
    ses.create_configuration_set_event_destination(ConfigurationSetName=cs, EventDestination=good)
    stored = _destinations(ses, cs)
    assert sorted(stored) == ["plainname"], f"only the accepted destination should exist: {sorted(stored)!r}"
    dims = stored["plainname"]["CloudWatchDestination"]["DimensionConfigurations"]
    assert dims == good["CloudWatchDestination"]["DimensionConfigurations"], (
        f"accepted dimension did not read back as sent: {dims!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
