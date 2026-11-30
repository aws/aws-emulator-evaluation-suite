"""send-email-through-paused-configuration-set-rejected-ahead-of-sender-verification."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-email-through-paused-configuration-set-rejected-ahead-of-sender-verification"
GROUP = "sending-pause"
SERVICES = ["sesv2"]

_RECIPIENT = "success@simulator.amazonses.com"


def _deleting(undo, *gone_codes):
    """Cleanup wrapper: a delete that fails for any reason but the resource being gone raises."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal; a call that is accepted fails the check."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the send was accepted although it should be refused: {accepted!r}")


def _await_refusal(call, wanted_code: str, *, attempts: int = 20) -> tuple[str, str]:
    """Repeat ``call`` until its refusal code is ``wanted_code``: a sending switch reaches the
    send path a few seconds after the configuration set records it."""
    seen = None
    for _ in range(attempts):
        seen = _refused(call)
        if seen[0] == wanted_code:
            return seen
        time.sleep(2)
    raise AssertionError(f"the send never answered {wanted_code}; the last refusal was {seen!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """SendEmail through a configuration set whose sending is off answers SendingPausedException
    before the unverified-sender refusal, for simple, template and raw content alike, and turning
    sending back on hands the same request back to the sender-verification refusal.
    """
    ses = ctx.client("sesv2")
    sender = f"{ctx.unique_name('sim2real-pause-from-')}@example.com"
    config_set = ctx.unique_name("sim2real-pause-set-")

    ses.create_configuration_set(
        ConfigurationSetName=config_set, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(
        _deleting(
            lambda: ses.delete_configuration_set(ConfigurationSetName=config_set),
            "NotFoundException",
        )
    )

    contents = {
        "simple": {
            "Simple": {
                "Subject": {"Data": "pause probe"},
                "Body": {"Text": {"Data": "simple body"}},
            }
        },
        "template": {
            "Template": {
                "TemplateContent": {"Subject": "pause probe", "Text": "hello {{who}}"},
                "TemplateData": '{"who": "Jane Doe"}',
            }
        },
        "raw": {
            "Raw": {
                "Data": (
                    f"From: {sender}\r\nTo: {_RECIPIENT}\r\nSubject: pause probe\r\n"
                    "Content-Type: text/plain\r\n\r\nraw body\r\n"
                ).encode()
            }
        },
    }

    def send(form: str):
        return lambda: ses.send_email(
            FromEmailAddress=sender,
            Destination={"ToAddresses": [_RECIPIENT]},
            Content=contents[form],
            ConfigurationSetName=config_set,
        )

    unverified = (
        "MessageRejected",
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {sender}",
    )
    enabled = ses.get_configuration_set(ConfigurationSetName=config_set)["SendingOptions"]
    assert enabled == {"SendingEnabled": True}, (
        f"a new configuration set should report sending on, got {enabled!r}"
    )
    before = _refused(send("simple"))
    assert before == unverified, (
        f"with sending on, the unverified sender should be the refusal; got {before!r}"
    )

    ses.put_configuration_set_sending_options(
        ConfigurationSetName=config_set, SendingEnabled=False
    )
    stored = ses.get_configuration_set(ConfigurationSetName=config_set)["SendingOptions"]
    assert stored == {"SendingEnabled": False}, (
        f"GetConfigurationSet should report sending off after the switch, got {stored!r}"
    )

    paused = ("SendingPausedException", f"Sending is paused for configuration set {config_set}")
    first = _await_refusal(send("simple"), "SendingPausedException")
    assert first == paused, f"simple content through the paused set was refused with {first!r}"
    for form in ("template", "raw"):
        got = _refused(send(form))
        assert got == paused, f"{form} content through the paused set was refused with {got!r}"

    ses.put_configuration_set_sending_options(
        ConfigurationSetName=config_set, SendingEnabled=True
    )
    after = _await_refusal(send("simple"), "MessageRejected")
    assert after == unverified, (
        f"with sending back on, the request should meet the sender check again; got {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
