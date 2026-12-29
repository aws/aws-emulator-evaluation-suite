"""delete-primary-meeting-removes-attached-replicas."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-primary-meeting-removes-attached-replicas"
GROUP = "replica-meetings"
SERVICES = ["chime-sdk-meetings"]

_ID_FORM = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_ENDED = ("NotFoundException", "The meeting has ended")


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


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _open_session(chime, ctx, label, **extra):
    """Create one meeting session and register its delete; returns its MeetingId."""
    meeting_id = chime.create_meeting(
        ClientRequestToken=ctx.unique_name(f"sim2real-{label}-"),
        MediaRegion=ctx.region,
        ExternalMeetingId=ctx.unique_name(f"sim2real-{label}-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        **extra,
    )["Meeting"]["MeetingId"]
    ctx.on_cleanup(_teardown(lambda m=meeting_id: chime.delete_meeting(MeetingId=m), "NotFoundException"))
    assert _ID_FORM.fullmatch(meeting_id), f"the {label} MeetingId is not a GUID (length {len(meeting_id)})"
    return meeting_id


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a primary meeting also deletes every replica attached to it, so the replicas
    refuse reads and new attendees, while an unrelated meeting stays live.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/dg/media-replication.html
    """
    chime = ctx.client("chime-sdk-meetings")
    primary = _open_session(chime, ctx, "primary")
    replicas = [_open_session(chime, ctx, f"replica{n}", PrimaryMeetingId=primary) for n in range(2)]
    bystander = _open_session(chime, ctx, "bystander")

    for replica in replicas:
        linked = chime.get_meeting(MeetingId=replica)["Meeting"].get("PrimaryMeetingId")
        assert linked == primary, f"a replica reports PrimaryMeetingId {linked!r}, expected the primary's id"
        attendee = chime.create_attendee(MeetingId=replica, ExternalUserId=ctx.unique_name("sim2real-viewer-"))
        assert _ID_FORM.fullmatch(attendee["Attendee"]["AttendeeId"]), "a replica attendee id is not a GUID"

    chime.delete_meeting(MeetingId=primary)

    got = _refused(lambda: chime.get_meeting(MeetingId=primary))
    assert got == _ENDED, f"GetMeeting on the deleted primary answered {got!r}, expected {_ENDED!r}"

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    for n, replica in enumerate(replicas):
        # The replicas' removal may trail the primary's delete; wait for each to end.
        while True:
            try:
                chime.get_meeting(MeetingId=replica)
            except ClientError as exc:
                got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"replica {n} still answers GetMeeting after its primary was deleted")
            time.sleep(2)
        gone = ("NotFoundException", f"Meeting <{replica}> not found")
        assert got == gone, f"GetMeeting on replica {n} answered {got!r}, expected {gone!r}"
        joined = _refused(
            lambda r=replica: chime.create_attendee(MeetingId=r, ExternalUserId=ctx.unique_name("sim2real-late-"))
        )
        assert joined == gone, f"CreateAttendee on replica {n} answered {joined!r}, expected {gone!r}"

    still = chime.get_meeting(MeetingId=bystander)["Meeting"]
    assert still["MeetingId"] == bystander, f"the unrelated meeting reads back as {still.get('MeetingId')!r}"
    assert "PrimaryMeetingId" not in still, (
        f"the unrelated meeting reports PrimaryMeetingId {still.get('PrimaryMeetingId')!r}, expected none"
    )
    newcomer = chime.create_attendee(MeetingId=bystander, ExternalUserId=ctx.unique_name("sim2real-guest-"))
    assert _ID_FORM.fullmatch(newcomer["Attendee"]["AttendeeId"]), "the unrelated meeting's attendee id is not a GUID"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
