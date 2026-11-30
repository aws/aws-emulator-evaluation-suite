"""send-email-through-paused-configuration-set-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-email-through-paused-configuration-set-rejected"
GROUP = "sending"
SERVICES = ["ses"]

# Mailbox simulator recipient: sandbox accounts may address it without verifying it.
_RECIPIENT = "success@simulator.amazonses.com"


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the ClientError ``fn`` raises; an accepted send raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the send was expected to be refused, but it was accepted: {result!r}")


def _await_refusal(send, leave: str, *, budget_s: float = 90.0) -> tuple[str, str]:
    """Repeat ``send`` while it still answers ``leave`` (a set change not yet seen by the send path)."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _refusal(send)
        if got[0] != leave:
            return got
        if time.monotonic() >= deadline:
            raise AssertionError(f"the send still answered {got!r} after {budget_s}s")
        time.sleep(2)


def _sending_enabled(ses, name: str) -> bool:
    attrs = ses.describe_configuration_set(
        ConfigurationSetName=name, ConfigurationSetAttributeNames=["reputationOptions"]
    )
    return attrs["ReputationOptions"]["SendingEnabled"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SendEmail through a configuration set whose sending is disabled is refused with
    ConfigurationSetSendingPausedException ahead of the sender check, while a twin enabled set
    reaches the sender check, and re-enabling the set restores that answer.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_UpdateConfigurationSetSendingEnabled.html
    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_SendEmail.html
    """
    ses = ctx.client("ses")
    # An address that is no identity at all: no verification mail is ever sent to it.
    sender = f"{ctx.unique_name('sim2real-pause-from-')}@example.com"
    halted = ctx.unique_name("sim2real-pause-halted-")
    open_set = ctx.unique_name("sim2real-pause-open-")

    for name in (halted, open_set):
        ses.create_configuration_set(ConfigurationSet={"Name": name})
        ctx.on_cleanup(lambda n=name: ses.delete_configuration_set(ConfigurationSetName=n))

    def send(config_set: str):
        return lambda: ses.send_email(
            Source=sender,
            Destination={"ToAddresses": [_RECIPIENT]},
            ConfigurationSetName=config_set,
            Message={
                "Subject": {"Data": "configuration set pause"},
                "Body": {"Text": {"Data": "This message is refused before delivery."}},
            },
        )

    unverified = (
        "MessageRejected",
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {sender}",
    )
    paused = ("ConfigurationSetSendingPausedException", f"Sending is paused for configuration set {halted}")

    before = _await_refusal(send(halted), "ConfigurationSetDoesNotExist")
    assert before == unverified, f"an enabled set must reach the sender check {unverified!r}; got {before!r}"

    ses.update_configuration_set_sending_enabled(ConfigurationSetName=halted, Enabled=False)
    assert _sending_enabled(ses, halted) is False, "DescribeConfigurationSet must report sending disabled"

    got = _await_refusal(send(halted), "MessageRejected")
    assert got == paused, f"expected {paused!r} for the disabled set, got {got!r}"

    twin = _await_refusal(send(open_set), "ConfigurationSetDoesNotExist")
    assert twin == unverified, f"the twin enabled set must still answer {unverified!r}; got {twin!r}"
    assert _sending_enabled(ses, open_set) is True, "pausing one set must leave its twin enabled"

    ses.update_configuration_set_sending_enabled(ConfigurationSetName=halted, Enabled=True)
    assert _sending_enabled(ses, halted) is True, "DescribeConfigurationSet must report sending re-enabled"
    resumed = _await_refusal(send(halted), "ConfigurationSetSendingPausedException")
    assert resumed == unverified, f"re-enabled set must reach the sender check again; got {resumed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
