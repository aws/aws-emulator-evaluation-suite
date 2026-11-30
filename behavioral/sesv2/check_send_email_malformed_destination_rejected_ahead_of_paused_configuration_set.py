"""send-email-malformed-destination-rejected-ahead-of-paused-configuration-set."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-email-malformed-destination-rejected-ahead-of-paused-configuration-set"
GROUP = "sending-pause"
SERVICES = ["sesv2"]


def _drop(remove, *gone):
    """Cleanup that raises unless the delete succeeded or the resource was already gone."""

    def _do() -> None:
        try:
            remove()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _do


def _why_refused(call) -> tuple[str, str]:
    """Code and message of the refusal; an accepted send raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the send was accepted: {result!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Through a configuration set whose sending is off, a To address with no domain part is
    refused as a bad request, while the same send to a well-formed address is refused as paused.
    """
    ses = ctx.client("sesv2")
    origin = f"{ctx.unique_name('sim2real-order-')}@example.com"
    halted = ctx.unique_name("sim2real-order-set-")
    ses.create_configuration_set(
        ConfigurationSetName=halted, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(
        _drop(lambda: ses.delete_configuration_set(ConfigurationSetName=halted), "NotFoundException")
    )
    ses.put_configuration_set_sending_options(ConfigurationSetName=halted, SendingEnabled=False)

    def to(address: str):
        return lambda: ses.send_email(
            FromEmailAddress=origin,
            Destination={"ToAddresses": [address]},
            Content={
                "Simple": {
                    "Subject": {"Data": "ordering"},
                    "Body": {"Text": {"Data": "which refusal comes first"}},
                }
            },
            ConfigurationSetName=halted,
        )

    paused = ("SendingPausedException", f"Sending is paused for configuration set {halted}")
    neighbour = None
    for _ in range(20):
        # A sending switch reaches the send path a few seconds after the set records it.
        neighbour = _why_refused(to("success@simulator.amazonses.com"))
        if neighbour == paused:
            break
        time.sleep(2)
    assert neighbour == paused, (
        f"the well-formed recipient through the paused set gave {neighbour!r}"
    )

    malformed = _why_refused(to("jane.doe"))
    assert malformed == ("BadRequestException", "Missing final '@domain'"), (
        f"a recipient with no domain through the paused set gave {malformed!r}"
    )

    state = ses.get_configuration_set(ConfigurationSetName=halted)["SendingOptions"]
    assert state == {"SendingEnabled": False}, f"the set's sending options read {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
