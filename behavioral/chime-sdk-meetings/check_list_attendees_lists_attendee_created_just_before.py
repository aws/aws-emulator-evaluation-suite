"""list-attendees-lists-attendee-created-just-before."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-attendees-lists-attendee-created-just-before"
GROUP = "consistency"
SERVICES = ["chime-sdk-meetings"]

_GUID = re.compile(r"^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$")
# A join token is opaque text of 2 to 2048 characters in a token alphabet.
_JOIN_TOKEN = re.compile(r"^[A-Za-z0-9+/=_.-]{2,2048}$")
_CAPS = {"Audio": "SendReceive", "Video": "Receive", "Content": "Receive"}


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


def _listing(chime, meeting_id: str) -> list[dict]:
    """Every attendee of the meeting, across all NextToken pages."""
    out: list[dict] = []
    kwargs = {"MeetingId": meeting_id}
    for _ in range(20):
        page = chime.list_attendees(**kwargs)
        out.extend(page["Attendees"])
        if not page.get("NextToken"):
            return out
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError(f"ListAttendees still paging after 20 pages ({len(out)} entries)")


def _until_listed(chime, meeting_id: str, want: set[str], budget_s: float = 30.0) -> list[dict]:
    """The meeting's listing once it holds every id in ``want``; raises when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        entries = _listing(chime, meeting_id)
        if want <= {a["AttendeeId"] for a in entries}:
            return entries
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s}s ListAttendees held {len(entries)} attendees, "
                f"missing {len(want - {a['AttendeeId'] for a in entries})} just created"
            )
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An attendee CreateAttendee has just returned appears in ListAttendees with the same id,
    external user id, capabilities and join token, beside the ones written before it.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/dg/create-attendee.html
    """
    chime = ctx.client("chime-sdk-meetings")
    meeting_id = chime.create_meeting(
        ClientRequestToken=ctx.unique_name("sim2real-tok-"),
        MediaRegion=ctx.region,
        ExternalMeetingId=ctx.unique_name("sim2real-raw-"),
    )["Meeting"]["MeetingId"]
    ctx.on_cleanup(
        _teardown(lambda: chime.delete_meeting(MeetingId=meeting_id), "NotFoundException")
    )
    assert _GUID.match(meeting_id), (
        f"CreateMeeting returned a MeetingId of length {len(meeting_id)} that is not a GUID"
    )

    written: list[dict] = []
    for n in range(3):
        a = chime.create_attendee(
            MeetingId=meeting_id,
            ExternalUserId=ctx.unique_name(f"sim2real-guest{n}-"),
            Capabilities=_CAPS,
        )["Attendee"]
        assert _GUID.match(a["AttendeeId"]), (
            f"CreateAttendee returned an AttendeeId of length {len(a['AttendeeId'])} "
            "that is not a GUID"
        )
        token = a.get("JoinToken")
        assert isinstance(token, str) and _JOIN_TOKEN.match(token), (
            f"CreateAttendee returned a JoinToken of type {type(token).__name__}, "
            f"length {len(token) if isinstance(token, str) else 0}, "
            "not 2 to 2048 token characters"
        )
        written.append(a)
        entries = _until_listed(chime, meeting_id, {w["AttendeeId"] for w in written})
        assert len(entries) == len(written), (
            f"after {len(written)} creates ListAttendees held {len(entries)} attendees"
        )

    by_id = {a["AttendeeId"]: a for a in entries}
    for w in written:
        got = by_id[w["AttendeeId"]]
        shown = (got.get("ExternalUserId"), got.get("Capabilities"))
        assert shown == (w["ExternalUserId"], _CAPS), (
            f"listed attendee shows (ExternalUserId, Capabilities) {shown!r}, "
            f"CreateAttendee returned {(w['ExternalUserId'], w.get('Capabilities'))!r}"
        )
        assert got.get("JoinToken") == w["JoinToken"], (
            f"listed attendee JoinToken present={'JoinToken' in got}, "
            "not the one CreateAttendee returned"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
