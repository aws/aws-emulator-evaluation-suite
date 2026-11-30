"""send-email-refused-once-its-configuration-set-is-deleted-then-recreated."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-email-refused-once-its-configuration-set-is-deleted-then-recreated"
GROUP = "configuration-set-send-path"
SERVICES = ["sesv2"]


def _refusal(fn) -> tuple[str, str]:
    """The (Code, Message) the call is refused with; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"SendEmail was expected to be refused but returned {answer!r}")


def _await_refusal(ctx, send, wanted: str, passing: str) -> tuple[str, str]:
    """Re-send until the refusal code is ``wanted``; only ``passing`` may answer meanwhile."""
    deadline = time.monotonic() + max(ctx.time_left() - 30.0, 10.0)
    pause = 1.0
    for _ in range(25):
        got = _refusal(send)
        if got[0] == wanted:
            return got
        assert got[0] == passing, f"SendEmail answered {got!r} while waiting for {wanted}"
        if time.monotonic() + pause > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"SendEmail still answered {got!r}, never {wanted}, before the deadline")


def _drop_set(ses, name: str) -> None:
    try:
        ses.delete_configuration_set(ConfigurationSetName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SendEmail resolves its ConfigurationSetName at send time: after the set is deleted the send
    is refused with NotFoundException naming it, and a set re-created under that name lets the
    same request through to the sender check again.
    """
    ses = ctx.client("sesv2")
    sender = ctx.unique_name("sim2real-csgone-from-") + "@example.com"
    cset = ctx.unique_name("sim2real-csgone-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    unverified = (
        "MessageRejected",
        "Email address is not verified. The following identities failed the check in region "
        f"{ctx.region.upper()}: {sender}",
    )
    missing = ("NotFoundException", f"Configuration set <{cset}> does not exist.")

    def send():
        return ses.send_email(
            FromEmailAddress=sender,
            Destination={"ToAddresses": ["success@simulator.amazonses.com"]},
            ConfigurationSetName=cset,
            Content={"Simple": {"Subject": {"Data": "set lookup"},
                                "Body": {"Text": {"Data": "resolved per send"}}}},
        )

    ses.create_configuration_set(ConfigurationSetName=cset, Tags=tag)
    ctx.on_cleanup(lambda name=cset: _drop_set(ses, name))
    got = _await_refusal(ctx, send, "MessageRejected", "NotFoundException")
    assert got == unverified, f"with the set in place SendEmail was refused with {got!r}"

    ses.delete_configuration_set(ConfigurationSetName=cset)
    read = _refusal(lambda: ses.get_configuration_set(ConfigurationSetName=cset))
    assert read == missing, f"GetConfigurationSet on the deleted set returned {read!r}"
    got = _await_refusal(ctx, send, "NotFoundException", "MessageRejected")
    assert got == missing, f"SendEmail naming the deleted set was refused with {got!r}"

    ses.create_configuration_set(ConfigurationSetName=cset, Tags=tag)
    ctx.on_cleanup(lambda name=cset: _drop_set(ses, name))
    got = _await_refusal(ctx, send, "MessageRejected", "NotFoundException")
    assert got == unverified, f"after re-creating the set SendEmail was refused with {got!r}"
    listed = ses.get_configuration_set(ConfigurationSetName=cset)["ConfigurationSetName"]
    assert listed == cset, f"GetConfigurationSet on the re-created set named {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
