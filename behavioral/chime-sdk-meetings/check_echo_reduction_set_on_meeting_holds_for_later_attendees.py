"""echo-reduction-set-on-meeting-holds-for-later-attendees."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "echo-reduction-set-on-meeting-holds-for-later-attendees"
GROUP = "meeting-features"
SERVICES = ["chime-sdk-meetings"]

_ID_FORM = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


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


def _echo(meeting):
    return ((meeting.get("MeetingFeatures") or {}).get("Audio") or {}).get("EchoReduction")


def _attendees(chime, meeting_id):
    """Every ExternalUserId ListAttendees pages through for the meeting."""
    found, token = set(), None
    while True:
        page = chime.list_attendees(MeetingId=meeting_id, **({"NextToken": token} if token else {}))
        found |= {a["ExternalUserId"] for a in page["Attendees"]}
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Echo reduction set by CreateMeetingWithAttendees is a meeting-wide feature: GetMeeting
    keeps reporting it after more attendees join, and a meeting created without it reports none.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/dg/chime-sdk-faq.html
    """
    chime = ctx.client("chime-sdk-meetings")
    founders = [ctx.unique_name(f"sim2real-host{n}-") for n in range(2)]
    created = chime.create_meeting_with_attendees(
        ClientRequestToken=ctx.unique_name("sim2real-echo-"),
        MediaRegion=ctx.region,
        ExternalMeetingId=ctx.unique_name("sim2real-echo-"),
        MeetingFeatures={"Audio": {"EchoReduction": "AVAILABLE"}},
        Attendees=[{"ExternalUserId": u} for u in founders],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    meeting_id = created["Meeting"]["MeetingId"]
    ctx.on_cleanup(_teardown(lambda: chime.delete_meeting(MeetingId=meeting_id), "NotFoundException"))
    assert _ID_FORM.fullmatch(meeting_id), f"the MeetingId is not a GUID (length {len(meeting_id)})"
    assert created.get("Errors", []) == [], f"CreateMeetingWithAttendees reported entry errors {created['Errors']!r}"
    for founder in created["Attendees"]:
        assert _ID_FORM.fullmatch(founder["AttendeeId"]), "a founding attendee's id is not a GUID"
    made = sorted(a["ExternalUserId"] for a in created["Attendees"])
    assert made == sorted(founders), f"the meeting was created with attendees {made!r}, expected {sorted(founders)!r}"

    plain = chime.create_meeting(
        ClientRequestToken=ctx.unique_name("sim2real-plain-"),
        MediaRegion=ctx.region,
        ExternalMeetingId=ctx.unique_name("sim2real-plain-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Meeting"]["MeetingId"]
    ctx.on_cleanup(_teardown(lambda: chime.delete_meeting(MeetingId=plain), "NotFoundException"))
    assert _ID_FORM.fullmatch(plain), f"the twin MeetingId is not a GUID (length {len(plain)})"

    before = _echo(chime.get_meeting(MeetingId=meeting_id)["Meeting"])
    assert before == "AVAILABLE", f"GetMeeting reports EchoReduction {before!r}, expected 'AVAILABLE'"

    late = ctx.unique_name("sim2real-late-")
    joined = chime.create_attendee(MeetingId=meeting_id, ExternalUserId=late)["Attendee"]
    assert _ID_FORM.fullmatch(joined["AttendeeId"]), "the later attendee's id is not a GUID"
    batch = chime.batch_create_attendee(
        MeetingId=meeting_id, Attendees=[{"ExternalUserId": ctx.unique_name("sim2real-batch-")}]
    )
    assert batch.get("Errors", []) == [], f"BatchCreateAttendee reported entry errors {batch['Errors']!r}"
    assert len(batch["Attendees"]) == 1, f"BatchCreateAttendee returned {len(batch['Attendees'])} attendees, expected 1"
    assert _ID_FORM.fullmatch(batch["Attendees"][0]["AttendeeId"]), "the batch attendee's id is not a GUID"

    after = _echo(chime.get_meeting(MeetingId=meeting_id)["Meeting"])
    assert after == "AVAILABLE", f"after more attendees joined GetMeeting reports EchoReduction {after!r}"

    expected = set(founders) | {late}
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        listed = _attendees(chime, meeting_id)
        if expected <= listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the meeting lists attendees {sorted(listed)!r}, missing {sorted(expected - listed)!r}")
        time.sleep(2)

    unset = _echo(chime.get_meeting(MeetingId=plain)["Meeting"])
    assert unset is None, f"a meeting created without audio features reports EchoReduction {unset!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
