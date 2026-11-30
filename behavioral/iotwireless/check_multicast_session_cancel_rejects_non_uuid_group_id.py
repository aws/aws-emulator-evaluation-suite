"""multicast-session-cancel-rejects-non-uuid-group-id."""
from __future__ import annotations

import datetime
import time
import uuid
import xml.etree.ElementTree as ET

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multicast-session-cancel-rejects-non-uuid-group-id"
GROUP = "multicast-session-scheduling"
SERVICES = ["iotwireless"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[int, str, str]:
    """(HTTP status, error code, message) of the refusal ``fn`` raises; a success raises.

    A refusal sent as an XML error document is read from that document.
    """
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        message = err.get("Message") or ""
        if message.lstrip().startswith("<"):
            root = ET.fromstring(message)
            return status, root.tag, (root.findtext("Message") or "").strip()
        return status, err["Code"], message
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _session(iotw, group_id: str) -> dict:
    return iotw.get_multicast_group_session(Id=group_id)["LoRaWAN"]


def _poll_session_start(iotw, group_id: str, want: datetime.datetime | None) -> dict:
    """Read the group's session until its start time is ``want`` (None: no future start)."""
    for _ in range(15):
        session = _session(iotw, group_id)
        start = session.get("SessionStartTime")
        if want is None and (start is None or start.year == 1970):
            return session
        if want is not None and start == want:
            return session
        time.sleep(2)
    raise AssertionError(f"session start never read {want!r}; last session read {session!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CancelMulticastGroupSession refuses a group id that is not a UUID with ValidationException
    "Bad Request" and cancels nothing, while the group's own id cancels its scheduled session.

    Reference: https://docs.aws.amazon.com/iot-wireless/latest/apireference/API_CancelMulticastGroupSession.html
    """
    iotw = ctx.client("iotwireless")

    group_id = iotw.create_multicast_group(
        Name=ctx.unique_name("sim2real-behav-iotw-mgc-"),
        LoRaWAN={"RfRegion": "US915", "DlClass": "ClassC"},
        Tags=[{"Key": "sim2real", "Value": "multicast-cancel"}],
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: iotw.delete_multicast_group(Id=group_id), "ResourceNotFoundException"
    ))
    ctx.on_cleanup(_teardown(
        lambda: iotw.cancel_multicast_group_session(Id=group_id), "ResourceNotFoundException"
    ))

    # Whole seconds; a session may start between 3 minutes and 48 hours from now.
    start_at = (
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=45)
    ).replace(microsecond=0)
    iotw.start_multicast_group_session(
        Id=group_id,
        LoRaWAN={"SessionStartTime": start_at, "SessionTimeout": 64, "DlDr": 8,
                 "DlFreq": 923300000},
    )
    scheduled = _poll_session_start(iotw, group_id, start_at)
    assert scheduled["SessionTimeout"] == 64, f"scheduled session reads {scheduled!r}"
    status = iotw.get_multicast_group(Id=group_id)["Status"]
    assert status == "Session_Waiting", f"a group with a scheduled session reports {status!r}"

    unknown = str(uuid.uuid4())
    got = _refusal(lambda: iotw.cancel_multicast_group_session(Id=unknown))
    assert got == (
        404,
        "ResourceNotFoundException",
        "Cannot complete the step because resource is not found, with resource type "
        f"MulticastGroup, resource Id {unknown}",
    ), f"cancelling an unknown UUID-form group id answered {got!r}"

    not_a_uuid = group_id.replace("-", "")
    got = _refusal(lambda: iotw.cancel_multicast_group_session(Id=not_a_uuid))
    assert got == (400, "ValidationException", "Bad Request"), (
        f"cancelling with the group id stripped of its dashes answered {got!r}"
    )

    still = _session(iotw, group_id)
    assert still.get("SessionStartTime") == start_at, (
        f"a refused cancel touched the scheduled session: {still!r}"
    )

    iotw.cancel_multicast_group_session(Id=group_id)
    _poll_session_start(iotw, group_id, None)
    status = iotw.get_multicast_group(Id=group_id)["Status"]
    assert status == "Pending", f"a group whose session was cancelled reports Status {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
