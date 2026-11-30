"""batch-create-attendee-known-external-user-id-returns-original-attendee."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "batch-create-attendee-known-external-user-id-returns-original-attendee"
GROUP = "attendee-idempotency"
SERVICES = ["chime-sdk-meetings"]

_AUDIO_ONLY = {"Audio": "SendReceive", "Video": "None", "Content": "None"}
_DEFAULT = {"Audio": "SendReceive", "Video": "SendReceive", "Content": "SendReceive"}
_GUID = re.compile(r"^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ExternalUserId is an idempotency token: a batch naming one already in the meeting
    answers with that attendee's original id, join token and capabilities, ignoring the
    capabilities the batch asked for, and creates only the attendees that are new.
    """
    chime = ctx.client("chime-sdk-meetings")
    meeting_id = chime.create_meeting(
        ClientRequestToken=ctx.unique_name("sim2real-behav-idem-"),
        MediaRegion="us-east-1",  # the meeting's media Region, not the API endpoint
        ExternalMeetingId=ctx.unique_name("sim2real-behav-idem-"),
    )["Meeting"]["MeetingId"]
    ctx.on_cleanup(lambda: chime.delete_meeting(MeetingId=meeting_id))
    assert _GUID.match(meeting_id), f"CreateMeeting returned a MeetingId of length {len(meeting_id)} that is not a GUID"

    known_user = ctx.unique_name("known-")
    fresh_user = ctx.unique_name("fresh-")
    first = chime.create_attendee(
        MeetingId=meeting_id, ExternalUserId=known_user, Capabilities=_AUDIO_ONLY
    )["Attendee"]
    assert _GUID.match(first["AttendeeId"]), "CreateAttendee returned an AttendeeId that is not a GUID"
    assert first["Capabilities"] == _AUDIO_ONLY, f"the first attendee was created with {first['Capabilities']!r}"

    batch = chime.batch_create_attendee(
        MeetingId=meeting_id,
        Attendees=[
            {"ExternalUserId": known_user, "Capabilities": _DEFAULT},
            {"ExternalUserId": fresh_user},
        ],
    )
    assert batch["Errors"] == [], f"the batch reported per-attendee errors {batch['Errors']!r}"
    by_user = {a["ExternalUserId"]: a for a in batch["Attendees"]}
    assert sorted(by_user) == sorted([known_user, fresh_user]), (
        f"the batch answered for {len(by_user)} user(s), expected the known and the fresh one"
    )
    again = by_user[known_user]
    assert again["AttendeeId"] == first["AttendeeId"], "the known user came back under a new AttendeeId"
    assert again["JoinToken"] == first["JoinToken"], "the known user came back with a new JoinToken"
    assert again["Capabilities"] == _AUDIO_ONLY, (
        f"the known user's answer carries {again['Capabilities']!r}, expected the original {_AUDIO_ONLY!r}"
    )
    assert _GUID.match(by_user[fresh_user]["AttendeeId"]), "the fresh user's AttendeeId is not a GUID"
    assert by_user[fresh_user]["AttendeeId"] != first["AttendeeId"], "the fresh user reused an AttendeeId"
    assert by_user[fresh_user]["Capabilities"] == _DEFAULT, (
        f"the fresh user was created with {by_user[fresh_user]['Capabilities']!r}, expected {_DEFAULT!r}"
    )

    stored = chime.get_attendee(MeetingId=meeting_id, AttendeeId=first["AttendeeId"])["Attendee"]
    assert stored["Capabilities"] == _AUDIO_ONLY, (
        f"after the batch the known attendee reads {stored['Capabilities']!r}, expected {_AUDIO_ONLY!r}"
    )
    want = sorted((u, a["AttendeeId"]) for u, a in by_user.items())
    # A listing may trail the batch; poll until it converges or the bound runs out.
    deadline = time.monotonic() + 30
    while True:
        listed = sorted(
            (a["ExternalUserId"], a["AttendeeId"])
            for a in chime.list_attendees(MeetingId=meeting_id)["Attendees"]
        )
        if listed == want or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == want, (
        f"the meeting lists {len(listed)} attendee(s), expected exactly the known and the fresh one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
