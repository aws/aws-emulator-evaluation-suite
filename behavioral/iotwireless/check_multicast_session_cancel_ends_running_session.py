"""multicast-session-cancel-ends-running-session."""
from __future__ import annotations

import base64
import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multicast-session-cancel-ends-running-session"
GROUP = "multicast-session-scheduling"
SERVICES = ["iotwireless"]

_LEAD_S = 200


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll_group_status(iotw, group_id: str, want: str, budget_s: float) -> dict:
    """GetMulticastGroup until its Status is ``want``, within ``budget_s`` seconds."""
    deadline = time.monotonic() + budget_s
    while True:
        group = iotw.get_multicast_group(Id=group_id)
        if group["Status"] == want:
            return group
        if time.monotonic() > deadline:
            raise AssertionError(
                f"group Status stayed {group['Status']!r}, never {want!r} within {budget_s:.0f}s"
            )
        time.sleep(2)


# timing:real-time — schedule: 180 s https://docs.aws.amazon.com/iot-wireless/latest/developerguide/lorawan-multicast-schedule-downlink.html
@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "timing:real-time",
      "plane:control")
def run(ctx) -> None:
    """A multicast session whose start time has passed puts the group In_Session and accepts
    downlinks; cancelling it succeeds and returns the group to Pending with its default session.

    Reference: https://docs.aws.amazon.com/iot-wireless/latest/developerguide/lorawan-multicast-schedule-downlink.html
    """
    iotw = ctx.client("iotwireless")

    group_id = iotw.create_multicast_group(
        Name=ctx.unique_name("sim2real-behav-iotw-mgr-"),
        LoRaWAN={"RfRegion": "US915", "DlClass": "ClassC"},
        Tags=[{"Key": "sim2real", "Value": "multicast-running"}],
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: iotw.delete_multicast_group(Id=group_id), "ResourceNotFoundException"
    ))
    ctx.on_cleanup(_teardown(
        lambda: iotw.cancel_multicast_group_session(Id=group_id), "ResourceNotFoundException"
    ))
    defaults = iotw.get_multicast_group(Id=group_id)["LoRaWAN"]["DefaultSessionParameters"]

    # Whole seconds; the earliest start AWS accepts is 3 minutes from now.
    start_at = (
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=_LEAD_S)
    ).replace(microsecond=0)
    iotw.start_multicast_group_session(
        Id=group_id,
        LoRaWAN={"SessionStartTime": start_at, "SessionTimeout": 1024, "DlDr": 8,
                 "DlFreq": 923300000},
    )
    waiting = _poll_group_status(iotw, group_id, "Session_Waiting", 30)
    assert waiting["LoRaWAN"]["DefaultSessionParameters"] == {"DlDr": 8, "DlFreq": 923300000}, (
        f"a scheduled session left the group's session parameters at "
        f"{waiting['LoRaWAN']['DefaultSessionParameters']!r}"
    )

    # The session starts on its schedule, up to 180 s after the start time it was given.
    _poll_group_status(iotw, group_id, "In_Session", _LEAD_S + 180)
    session = iotw.get_multicast_group_session(Id=group_id)["LoRaWAN"]
    assert (session.get("SessionStartTime"), session.get("SessionTimeout")) == (start_at, 1024), (
        f"the running session reads {session!r}"
    )
    sent = iotw.send_data_to_multicast_group(
        Id=group_id,
        PayloadData=base64.b64encode(b"\x01\x02\x03").decode(),
        WirelessMetadata={"LoRaWAN": {"FPort": 10}},
    )
    assert sent.get("MessageId"), f"a downlink to the running session returned {sent!r}"

    iotw.cancel_multicast_group_session(Id=group_id)
    ended = _poll_group_status(iotw, group_id, "Pending", 60)
    assert ended["LoRaWAN"]["DefaultSessionParameters"] == defaults, (
        f"after the cancel the group's session parameters read "
        f"{ended['LoRaWAN']['DefaultSessionParameters']!r}, not its defaults {defaults!r}"
    )
    after = iotw.get_multicast_group_session(Id=group_id)["LoRaWAN"]
    assert after.get("SessionStartTime") != start_at, (
        f"the cancelled session still reads its start time: {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
