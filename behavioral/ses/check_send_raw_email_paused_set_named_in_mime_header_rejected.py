"""send-raw-email-paused-set-named-in-mime-header-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-raw-email-paused-set-named-in-mime-header-rejected"
GROUP = "sending"
SERVICES = ["ses"]

_SIMULATOR = "success@simulator.amazonses.com"


def _answer(fn) -> tuple[str, str]:
    """The refusal ``fn`` meets as (code, message); a send that goes through fails the check."""
    try:
        sent = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"SendRawEmail accepted a message it should refuse: {sent!r}")


def _settle(fn, stale: str, *, limit_s: float = 90.0) -> tuple[str, str]:
    """Re-send until the answer is no longer ``stale``; raises once ``limit_s`` has passed."""
    end = time.monotonic() + limit_s
    while True:
        answer = _answer(fn)
        if answer[0] != stale:
            return answer
        if time.monotonic() >= end:
            raise AssertionError(f"SendRawEmail still answered {answer!r} after {limit_s}s")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _mime(sender: str, header_set: str) -> bytes:
    """A plain-text message whose only configuration-set reference is its X-SES header."""
    lines = [
        f"From: {sender}",
        f"To: {_SIMULATOR}",
        "Subject: header-selected configuration set",
        f"X-SES-CONFIGURATION-SET: {header_set}",
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=UTF-8",
        "",
        "Refused before delivery.",
        "",
    ]
    return "\r\n".join(lines).encode("ascii")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SendRawEmail honours a configuration set named only by the X-SES-CONFIGURATION-SET header:
    a disabled set refuses with ConfigurationSetSendingPausedException, an unknown name with
    ConfigurationSetDoesNotExist, and re-enabling the set lets the send reach the sender check.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/using-configuration-sets-in-email.html
    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_SendRawEmail.html
    """
    ses = ctx.client("ses")
    sender = f"{ctx.unique_name('sim2real-hdr-from-')}@example.com"
    config_set = ctx.unique_name("sim2real-hdr-set-")
    unknown_set = ctx.unique_name("sim2real-hdr-unknown-")

    ses.create_configuration_set(ConfigurationSet={"Name": config_set})
    ctx.on_cleanup(
        _teardown(
            lambda: ses.delete_configuration_set(ConfigurationSetName=config_set),
            "ConfigurationSetDoesNotExist",
        )
    )

    def raw(header_set: str):
        # No Source and no ConfigurationSetName: the MIME headers carry both.
        return lambda: ses.send_raw_email(RawMessage={"Data": _mime(sender, header_set)})

    sender_gate = (
        "MessageRejected",
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {sender}",
    )

    enabled = _settle(raw(config_set), "ConfigurationSetDoesNotExist")
    assert enabled == sender_gate, f"an enabled header set must reach {sender_gate!r}; got {enabled!r}"

    ghost = _answer(raw(unknown_set))
    assert ghost == ("ConfigurationSetDoesNotExist", f"Configuration set <{unknown_set}> does not exist."), (
        f"a header naming a set that was never created must be looked up and refused; got {ghost!r}"
    )

    ses.update_configuration_set_sending_enabled(ConfigurationSetName=config_set, Enabled=False)
    paused = _settle(raw(config_set), "MessageRejected")
    assert paused == (
        "ConfigurationSetSendingPausedException",
        f"Sending is paused for configuration set {config_set}",
    ), f"a disabled set named in the header must refuse the send as paused; got {paused!r}"
    rep = ses.describe_configuration_set(
        ConfigurationSetName=config_set, ConfigurationSetAttributeNames=["reputationOptions"]
    )["ReputationOptions"]
    assert rep["SendingEnabled"] is False, f"the set must read back as disabled, got {rep!r}"

    ses.update_configuration_set_sending_enabled(ConfigurationSetName=config_set, Enabled=True)
    resumed = _settle(raw(config_set), "ConfigurationSetSendingPausedException")
    assert resumed == sender_gate, f"once re-enabled the send must reach {sender_gate!r}; got {resumed!r}"

    ses.delete_configuration_set(ConfigurationSetName=config_set)
    gone = _settle(raw(config_set), "MessageRejected")
    assert gone == ("ConfigurationSetDoesNotExist", f"Configuration set <{config_set}> does not exist."), (
        f"after DeleteConfigurationSet the header name must no longer resolve; got {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
