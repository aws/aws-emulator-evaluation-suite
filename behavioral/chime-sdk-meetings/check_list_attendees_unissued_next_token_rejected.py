"""list-attendees-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-attendees-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["chime-sdk-meetings"]

_GUID = re.compile(r"^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$")
# Shaped like a continuation token, but never handed out by any ListAttendees answer.
_FORGED_TOKEN = base64.b64encode(b"resume-after-attendee-0000").decode()


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _ids(page) -> list[str]:
    return [a["AttendeeId"] for a in page["Attendees"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAttendees resumes from a NextToken it issued, and refuses one it never issued as a
    bad request, leaving the issued token and the attendee set untouched.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_meeting-chime_ListAttendees.html
    """
    chime = ctx.client("chime-sdk-meetings")
    meeting_id = chime.create_meeting(
        ClientRequestToken=ctx.unique_name("sim2real-tok-"),
        MediaRegion=ctx.region,
        ExternalMeetingId=ctx.unique_name("sim2real-forged-"),
    )["Meeting"]["MeetingId"]
    ctx.on_cleanup(
        _teardown(lambda: chime.delete_meeting(MeetingId=meeting_id), "NotFoundException")
    )
    assert _GUID.match(meeting_id), (
        f"CreateMeeting returned a MeetingId of length {len(meeting_id)} that is not a GUID"
    )

    created = set()
    for n in range(3):
        a = chime.create_attendee(
            MeetingId=meeting_id, ExternalUserId=ctx.unique_name(f"sim2real-seat{n}-")
        )["Attendee"]
        assert _GUID.match(a["AttendeeId"]), (
            f"CreateAttendee returned an AttendeeId of length {len(a['AttendeeId'])} "
            "that is not a GUID"
        )
        created.add(a["AttendeeId"])

    first = chime.list_attendees(MeetingId=meeting_id, MaxResults=2)
    issued = first.get("NextToken")
    assert issued, f"a 2-entry page over 3 attendees carried no NextToken: {first!r}"
    second = chime.list_attendees(MeetingId=meeting_id, MaxResults=2, NextToken=issued)
    assert set(_ids(first)) | set(_ids(second)) == created, (
        f"the issued token's chain listed {sorted(_ids(first) + _ids(second))!r}, "
        f"expected the {len(created)} created attendees"
    )

    assert _FORGED_TOKEN != issued, "the forged token collided with the issued one"
    got = _refusal(
        lambda: chime.list_attendees(MeetingId=meeting_id, MaxResults=2, NextToken=_FORGED_TOKEN)
    )
    assert got == ("BadRequestException", "Invalid pagination token"), (
        f"an unissued NextToken answered {got!r}, "
        "expected ('BadRequestException', 'Invalid pagination token')"
    )

    again = chime.list_attendees(MeetingId=meeting_id, MaxResults=2, NextToken=issued)
    assert _ids(again) == _ids(second), (
        f"after the refusal the issued token listed {_ids(again)!r}, before it {_ids(second)!r}"
    )
    whole = chime.list_attendees(MeetingId=meeting_id, MaxResults=100)
    assert set(_ids(whole)) == created and "NextToken" not in whole, (
        f"after the refusal the meeting lists {sorted(_ids(whole))!r} "
        f"(NextToken present: {'NextToken' in whole}), expected the {len(created)} created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
