"""event-destination-ceiling-per-configuration-set-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-destination-ceiling-per-configuration-set-rejected"
GROUP = "rejected"
SERVICES = ["sesv2"]

# 10 event destinations per configuration set, not adjustable; the ceiling is per set, so the
# check reaches it on its own set.
_CEILING = 10


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _cloudwatch_destination(dimension: str) -> dict:
    """A disabled CloudWatch destination: it needs no other resource and publishes nothing."""
    return {
        "Enabled": False,
        "MatchingEventTypes": ["SEND"],
        "CloudWatchDestination": {
            "DimensionConfigurations": [
                {
                    "DimensionName": dimension,
                    "DimensionValueSource": "MESSAGE_TAG",
                    "DefaultDimensionValue": "unset",
                }
            ]
        },
    }


def _destination_names(ses, config_set: str) -> set[str]:
    answer = ses.get_configuration_set_event_destinations(ConfigurationSetName=config_set)
    return {d["Name"] for d in answer["EventDestinations"]}


def _settled_names(ctx, ses, config_set: str, expected: set[str]) -> set[str]:
    """The set's destination names, re-read until they equal ``expected`` or the wait runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + (30.0 if left is None else max(5.0, min(30.0, left - 30.0)))
    while True:
        names = _destination_names(ses, config_set)
        if names == expected or time.monotonic() > deadline:
            return names
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A configuration set holds at most 10 event destinations: the 11th is refused and not stored,
    and once one is deleted the same 11th destination is accepted.
    """
    ses = ctx.client("sesv2")
    config_set = ctx.unique_name("sim2real-behav-edcap-")

    ses.create_configuration_set(
        ConfigurationSetName=config_set, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(
        _teardown(
            lambda: ses.delete_configuration_set(ConfigurationSetName=config_set),
            "NotFoundException",
        )
    )

    held = [f"dest-{i:02d}" for i in range(1, _CEILING + 1)]
    for index, name in enumerate(held):
        ses.create_configuration_set_event_destination(
            ConfigurationSetName=config_set,
            EventDestinationName=name,
            EventDestination=_cloudwatch_destination(f"dim{index}"),
        )
    stored = _settled_names(ctx, ses, config_set, set(held))
    assert stored == set(held), (
        f"after {_CEILING} accepted creates the set holds {sorted(stored)!r}, expected {held!r}"
    )

    extra = "dest-extra"
    got = _refusal(
        lambda: ses.create_configuration_set_event_destination(
            ConfigurationSetName=config_set,
            EventDestinationName=extra,
            EventDestination=_cloudwatch_destination("dimextra"),
        )
    )
    assert got == (
        "LimitExceededException",
        "Configuration set event destination limit exceeded.",
    ), f"the destination past the ceiling of {_CEILING} was refused as {got!r}"

    after_refusal = _settled_names(ctx, ses, config_set, set(held))
    assert after_refusal == set(held), (
        f"the refused destination changed the set: it now holds {sorted(after_refusal)!r}"
    )

    ses.delete_configuration_set_event_destination(
        ConfigurationSetName=config_set, EventDestinationName=held[0]
    )
    ses.create_configuration_set_event_destination(
        ConfigurationSetName=config_set,
        EventDestinationName=extra,
        EventDestination=_cloudwatch_destination("dimextra"),
    )
    expected = set(held[1:]) | {extra}
    final = _settled_names(ctx, ses, config_set, expected)
    assert final == expected, (
        f"after freeing one slot the set holds {sorted(final)!r}, expected {sorted(expected)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
