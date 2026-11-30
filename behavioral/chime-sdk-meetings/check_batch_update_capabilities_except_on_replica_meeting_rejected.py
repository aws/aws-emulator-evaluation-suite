"""batch-update-capabilities-except-on-replica-meeting-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-update-capabilities-except-on-replica-meeting-rejected"
GROUP = "replica-meetings"
SERVICES = ["chime-sdk-meetings"]

_DEFAULT = {"Audio": "SendReceive", "Video": "SendReceive", "Content": "SendReceive"}
_LISTEN_ONLY = {"Audio": "Receive", "Video": "Receive", "Content": "Receive"}
_REPLICA_MESSAGE = "Cannot set capabilities for replica meeting attendees"
_GUID = re.compile(r"^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the update was expected to be refused, but it succeeded: {answer!r}")


def _caps(chime, meeting_id, attendee_id):
    return chime.get_attendee(MeetingId=meeting_id, AttendeeId=attendee_id)["Attendee"]["Capabilities"]


def _guid(value, what):
    """``value`` once it is checked to be a GUID, as the service mints ``what``."""
    assert _GUID.match(value), f"the {what} is not a GUID (length {len(value)})"
    return value


def _meeting(chime, ctx, **extra):
    return chime.create_meeting(
        ClientRequestToken=ctx.unique_name("sim2real-behav-rep-"),
        MediaRegion="us-east-1",  # the meeting's media Region, not the API endpoint
        ExternalMeetingId=ctx.unique_name("sim2real-behav-rep-"),
        **extra,
    )["Meeting"]["MeetingId"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BatchUpdateAttendeeCapabilitiesExcept is refused on a replica meeting with
    BadRequestException, leaving its attendees' capabilities as they were, while the same
    update on the primary meeting applies to every attendee but the excluded one.
    """
    chime = ctx.client("chime-sdk-meetings")
    primary = _meeting(chime, ctx)
    ctx.on_cleanup(_teardown(lambda: chime.delete_meeting(MeetingId=primary), "NotFoundException"))
    _guid(primary, "primary MeetingId")
    replica = _meeting(chime, ctx, PrimaryMeetingId=primary)
    ctx.on_cleanup(_teardown(lambda: chime.delete_meeting(MeetingId=replica), "NotFoundException"))
    _guid(replica, "replica MeetingId")

    got = chime.get_meeting(MeetingId=replica)["Meeting"]
    assert got.get("PrimaryMeetingId") == primary, (
        f"the replica reports PrimaryMeetingId {got.get('PrimaryMeetingId')!r}, expected the primary's id"
    )

    p_kept, p_moved = (
        _guid(
            chime.create_attendee(MeetingId=primary, ExternalUserId=f"primary-{n}")["Attendee"]["AttendeeId"],
            "primary AttendeeId",
        )
        for n in range(2)
    )
    r_kept, r_moved = (
        _guid(
            chime.create_attendee(MeetingId=replica, ExternalUserId=f"replica-{n}")["Attendee"]["AttendeeId"],
            "replica AttendeeId",
        )
        for n in range(2)
    )

    refused = _refusal(
        lambda: chime.batch_update_attendee_capabilities_except(
            MeetingId=replica, ExcludedAttendeeIds=[{"AttendeeId": r_kept}], Capabilities=_LISTEN_ONLY
        )
    )
    assert refused == ("BadRequestException", _REPLICA_MESSAGE), (
        f"the update on the replica answered {refused!r}, "
        f"expected {('BadRequestException', _REPLICA_MESSAGE)!r}"
    )

    chime.batch_update_attendee_capabilities_except(
        MeetingId=primary, ExcludedAttendeeIds=[{"AttendeeId": p_kept}], Capabilities=_LISTEN_ONLY
    )
    # The batch update applies asynchronously; poll until the included attendee shows it.
    deadline = time.monotonic() + 60
    while True:
        moved = _caps(chime, primary, p_moved)
        if moved == _LISTEN_ONLY or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert moved == _LISTEN_ONLY, f"the included primary attendee has {moved!r}, expected {_LISTEN_ONLY!r}"
    kept = _caps(chime, primary, p_kept)
    assert kept == _DEFAULT, f"the excluded primary attendee changed to {kept!r}, expected {_DEFAULT!r}"

    for attendee_id, role in ((r_moved, "included"), (r_kept, "excluded")):
        caps = _caps(chime, replica, attendee_id)
        assert caps == _DEFAULT, (
            f"the {role} replica attendee has {caps!r} after the refused update, expected {_DEFAULT!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
