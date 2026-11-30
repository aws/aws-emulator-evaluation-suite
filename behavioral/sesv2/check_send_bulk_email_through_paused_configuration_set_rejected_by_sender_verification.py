"""send-bulk-email-through-paused-configuration-set-rejected-by-sender-verification."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-bulk-email-through-paused-configuration-set-rejected-by-sender-verification"
GROUP = "sending-pause"
SERVICES = ["sesv2"]

_SIMULATOR = "success@simulator.amazonses.com"


def _removal(delete, *absent_codes):
    """A cleanup that tolerates only the resource already being gone."""

    def _run() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _run


def _rejection(call) -> tuple[str, str]:
    """The (code, message) a call is rejected with; acceptance is itself a failure."""
    try:
        reply = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a rejection, the call returned {reply!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Once SendEmail through a set reports its sending paused, SendBulkEmail through that same set
    from an unverified sender is still refused for the sender, exactly as through a set that sends.
    """
    ses = ctx.client("sesv2")
    sender = f"{ctx.unique_name('sim2real-bulkpause-')}@example.com"
    label = [{"Key": "sim2real", "Value": CHECK}]
    stopped = ctx.unique_name("sim2real-bulk-off-")
    running = ctx.unique_name("sim2real-bulk-on-")
    for name in (stopped, running):
        ses.create_configuration_set(ConfigurationSetName=name, Tags=label)
        ctx.on_cleanup(
            _removal(
                lambda n=name: ses.delete_configuration_set(ConfigurationSetName=n),
                "NotFoundException",
            )
        )
    ses.put_configuration_set_sending_options(ConfigurationSetName=stopped, SendingEnabled=False)

    def single(set_name: str):
        return lambda: ses.send_email(
            FromEmailAddress=sender,
            Destination={"ToAddresses": [_SIMULATOR]},
            Content={
                "Simple": {
                    "Subject": {"Data": "bulk pause"},
                    "Body": {"Text": {"Data": "single send"}},
                }
            },
            ConfigurationSetName=set_name,
        )

    def bulk(set_name: str):
        return lambda: ses.send_bulk_email(
            FromEmailAddress=sender,
            DefaultContent={
                "Template": {
                    "TemplateContent": {"Subject": "bulk pause", "Text": "hi {{n}}"},
                    "TemplateData": '{"n": "Richard Roe"}',
                }
            },
            BulkEmailEntries=[{"Destination": {"ToAddresses": [_SIMULATOR]}}],
            ConfigurationSetName=set_name,
        )

    paused = ("SendingPausedException", f"Sending is paused for configuration set {stopped}")
    observed = None
    for _ in range(20):
        # The switch reaches the send path a few seconds after the set records it.
        observed = _rejection(single(stopped))
        if observed == paused:
            break
        time.sleep(2)
    assert observed == paused, f"SendEmail through the paused set never paused: {observed!r}"

    sender_refusal = (
        "MessageRejected",
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {sender}",
    )
    control = _rejection(bulk(running))
    assert control == sender_refusal, (
        f"SendBulkEmail through the sending set should be refused for the sender: {control!r}"
    )
    through_paused = _rejection(bulk(stopped))
    assert through_paused == sender_refusal, (
        f"SendBulkEmail through the paused set gave {through_paused!r}, not the sender refusal"
    )

    still_off = ses.get_configuration_set(ConfigurationSetName=stopped)["SendingOptions"]
    assert still_off == {"SendingEnabled": False}, (
        f"the paused set should still report sending off, got {still_off!r}"
    )
    again = _rejection(single(stopped))
    assert again == paused, f"SendEmail through the paused set afterwards gave {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
