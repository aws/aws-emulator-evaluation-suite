"""send-templated-email-through-paused-configuration-set-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-templated-email-through-paused-configuration-set-rejected"
GROUP = "sending"
SERVICES = ["ses"]

_TO = "success@simulator.amazonses.com"


def _code_and_message(call) -> tuple[str, str]:
    """What ``call`` was refused with; an accepted call is itself a failure."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"SendTemplatedEmail was accepted where a refusal was due: {out!r}")


def _past(call, transient: str, *, wait_s: float = 90.0) -> tuple[str, str]:
    """The first answer other than ``transient``, which a just-made change can still produce."""
    stop = time.monotonic() + wait_s
    while True:
        seen = _code_and_message(call)
        if seen[0] != transient:
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"still {seen!r} {wait_s}s after the change")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SendTemplatedEmail through a disabled configuration set is refused as paused before the
    sender or the template is checked, while an enabled twin set stops at the sender check, and
    re-enabling the set brings the sender answer back.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference/API_SendTemplatedEmail.html
    """
    ses = ctx.client("ses")
    sender = f"{ctx.unique_name('sim2real-tpl-from-')}@example.com"
    paused_set = ctx.unique_name("sim2real-tpl-paused-")
    live_set = ctx.unique_name("sim2real-tpl-live-")
    # Never created: the paused refusal must not depend on the template lookup.
    template = ctx.unique_name("sim2real-tpl-absent-")

    for cs in (paused_set, live_set):
        ses.create_configuration_set(ConfigurationSet={"Name": cs})
        ctx.on_cleanup(lambda cs=cs: ses.delete_configuration_set(ConfigurationSetName=cs))

    def templated(cs: str):
        return lambda: ses.send_templated_email(
            Source=sender,
            Destination={"ToAddresses": [_TO]},
            ConfigurationSetName=cs,
            Template=template,
            TemplateData=json.dumps({"who": "reader"}),
        )

    sender_gate = (
        "MessageRejected",
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {sender}",
    )
    paused = ("ConfigurationSetSendingPausedException", f"Sending is paused for configuration set {paused_set}")

    first = _past(templated(paused_set), "ConfigurationSetDoesNotExist")
    assert first == sender_gate, f"an enabled set must stop at the sender check {sender_gate!r}; got {first!r}"

    ses.update_configuration_set_sending_enabled(ConfigurationSetName=paused_set, Enabled=False)
    got = _past(templated(paused_set), "MessageRejected")
    assert got == paused, f"expected {paused!r} for the disabled set, got {got!r}"
    state = ses.describe_configuration_set(
        ConfigurationSetName=paused_set, ConfigurationSetAttributeNames=["reputationOptions"]
    )["ReputationOptions"]
    assert state["SendingEnabled"] is False, f"the set must read back as disabled: {state!r}"

    twin = _past(templated(live_set), "ConfigurationSetDoesNotExist")
    assert twin == sender_gate, f"the enabled twin must still answer {sender_gate!r}; got {twin!r}"

    ses.update_configuration_set_sending_enabled(ConfigurationSetName=paused_set, Enabled=True)
    resumed = _past(templated(paused_set), "ConfigurationSetSendingPausedException")
    assert resumed == sender_gate, f"the re-enabled set must reach {sender_gate!r}; got {resumed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
