"""cancel-session-on-unknown-multicast-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-session-on-unknown-multicast-group-rejected"
GROUP = "multicast-session"
SERVICES = ["iotwireless"]


def _missing_is_fine(undo):
    """Run ``undo``; a ResourceNotFoundException means already deleted, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return call


def _denial(fn) -> tuple:
    """``(code, Message, ResourceId, ResourceType)`` of the refusal ``fn`` raises."""
    try:
        answer = fn()
    except ClientError as exc:
        r = exc.response
        return (r["Error"]["Code"], r.get("Message"), r.get("ResourceId"), r.get("ResourceType"))
    raise AssertionError(f"the call should have been refused but returned {answer!r}")


def _not_found(group_id: str) -> tuple:
    return (
        "ResourceNotFoundException",
        "Cannot complete the step because resource is not found, with resource type "
        f"MulticastGroup, resource Id {group_id}",
        group_id,
        "MulticastGroup",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cancelling the session of a multicast group id that does not exist, or was deleted, is
    refused as not found naming the id, while cancelling on a live group without a session succeeds.

    Reference: https://docs.aws.amazon.com/iot-wireless/latest/apireference/API_CancelMulticastGroupSession.html
    """
    iotw = ctx.client("iotwireless")
    group_id = iotw.create_multicast_group(
        Name=ctx.unique_name("sim2real-behav-iotw-mccancel-"),
        LoRaWAN={"RfRegion": "US915", "DlClass": "ClassC"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Id"]
    ctx.on_cleanup(_missing_is_fine(lambda: iotw.delete_multicast_group(Id=group_id)))

    iotw.cancel_multicast_group_session(Id=group_id)
    defaults = iotw.get_multicast_group(Id=group_id)["LoRaWAN"]["DefaultSessionParameters"]
    session = iotw.get_multicast_group_session(Id=group_id)["LoRaWAN"]
    expected = (defaults["DlDr"], defaults["DlFreq"])
    assert None not in expected, f"the group should report default DlDr/DlFreq, got {defaults!r}"
    pair = (session["DlDr"], session["DlFreq"])
    assert pair == expected, (
        f"after a cancel the group's session should still read its default DlDr/DlFreq "
        f"{expected!r}, got {pair!r}"
    )

    unknown = "00000000-0000-4000-8000-0000000000cc"
    got = _denial(lambda: iotw.cancel_multicast_group_session(Id=unknown))
    assert got == _not_found(unknown), (
        f"cancelling the session of an unknown group should be refused as not found, got {got!r}"
    )
    read = _denial(lambda: iotw.get_multicast_group_session(Id=unknown))
    assert read == _not_found(unknown), (
        f"the unknown group should have no session to read either, got {read!r}"
    )

    iotw.delete_multicast_group(Id=group_id)
    for _ in range(15):
        try:
            iotw.get_multicast_group(Id=group_id)
        except ClientError as exc:
            r = exc.response
            state = (r["Error"]["Code"], r.get("Message"), r.get("ResourceId"), r.get("ResourceType"))
            break
        time.sleep(2)
    else:
        raise AssertionError("the deleted group still read back after 15 reads")
    assert state == _not_found(group_id), f"the deleted group should read as not found, got {state!r}"
    dead = _denial(lambda: iotw.cancel_multicast_group_session(Id=group_id))
    assert dead == _not_found(group_id), (
        f"cancelling the session of the deleted group should be refused as not found, got {dead!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
