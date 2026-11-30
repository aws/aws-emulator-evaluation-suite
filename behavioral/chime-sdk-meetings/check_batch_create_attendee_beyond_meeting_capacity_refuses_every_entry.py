"""batch-create-attendee-beyond-meeting-capacity-refuses-every-entry."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-create-attendee-beyond-meeting-capacity-refuses-every-entry"
GROUP = "batch-limits"
SERVICES = ["chime-sdk-meetings"]

# Attendees per meeting (quota L-B1CE561B) is listed Adjustable: No in the Chime SDK WebRTC quotas.
CAPACITY = 250
FULL_MESSAGE = f"Exceeded maximum number of attendees ({CAPACITY}) in a meeting"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(
        f"expected a refusal, but the batch was accepted: "
        f"{len(answer.get('Attendees', []))} attendee(s), errors {answer.get('Errors')!r}"
    )


def _external_ids(chime, meeting_id: str) -> list[str]:
    """Every attendee's ExternalUserId in the meeting, across all pages."""
    found: list[str] = []
    token = None
    while True:
        extra = {"NextToken": token} if token else {}
        page = chime.list_attendees(MeetingId=meeting_id, MaxResults=100, **extra)
        found.extend(a["ExternalUserId"] for a in page["Attendees"])
        token = page.get("NextToken")
        if not token:
            return found


def _drop_meeting(chime, meeting_id: str) -> None:
    try:
        chime.delete_meeting(MeetingId=meeting_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A batch that would take a meeting past 250 attendees is refused whole, even when part of it
    fits, and adds nobody; the part that fits is then accepted, and a full meeting refuses any batch.
    """
    chime = ctx.client("chime-sdk-meetings")
    meeting_id = chime.create_meeting(
        ClientRequestToken=str(uuid.uuid4()),
        MediaRegion=ctx.region,
        ExternalMeetingId=ctx.unique_name("sim2real-cap-"),
    )["Meeting"]["MeetingId"]
    ctx.on_cleanup(lambda mid=meeting_id: _drop_meeting(chime, mid))

    run_tag = uuid.uuid4().hex[:8]

    def person(label: str) -> str:
        return f"sim2real-{run_tag}-{label}"

    seated = [person(f"seat{i:03d}") for i in range(CAPACITY - 2)]
    for start in range(0, len(seated), 100):
        chunk = seated[start:start + 100]
        answer = chime.batch_create_attendee(
            MeetingId=meeting_id, Attendees=[{"ExternalUserId": e} for e in chunk]
        )
        assert answer["Errors"] == [], f"filling the meeting reported errors {answer['Errors']!r}"
        assert len(answer["Attendees"]) == len(chunk), (
            f"a batch of {len(chunk)} created {len(answer['Attendees'])} attendee(s)"
        )

    before = _external_ids(chime, meeting_id)
    assert sorted(before) == sorted(seated), (
        f"the meeting holds {len(before)} attendee(s) after filling, expected {len(seated)}"
    )

    # Two seats remain: a batch of three cannot fit, though its first two entries could.
    late = [person("late-a"), person("late-b"), person("late-c")]
    got = _refusal(lambda: chime.batch_create_attendee(
        MeetingId=meeting_id, Attendees=[{"ExternalUserId": e} for e in late]
    ))
    assert got == ("LimitExceededException", FULL_MESSAGE), f"over-capacity batch answered {got!r}"

    after_refusal = _external_ids(chime, meeting_id)
    admitted = sorted(set(after_refusal) & set(late))
    assert admitted == [], f"the refused batch still admitted {admitted!r}"
    assert len(after_refusal) == CAPACITY - 2, (
        f"the refused batch changed the meeting to {len(after_refusal)} attendee(s)"
    )

    # The entries that fit, sent alone, are accepted with no per-entry errors.
    fitting = chime.batch_create_attendee(
        MeetingId=meeting_id, Attendees=[{"ExternalUserId": e} for e in late[:2]]
    )
    assert fitting["Errors"] == [], f"the fitting batch reported errors {fitting['Errors']!r}"
    assert sorted(a["ExternalUserId"] for a in fitting["Attendees"]) == sorted(late[:2]), (
        f"the fitting batch returned {[a['ExternalUserId'] for a in fitting['Attendees']]!r}"
    )

    full = _external_ids(chime, meeting_id)
    assert len(full) == CAPACITY, f"the meeting holds {len(full)} attendee(s), expected {CAPACITY}"
    assert set(late[:2]) <= set(full), "the accepted attendees are missing from ListAttendees"

    # With every seat taken, a batch of entries none of which can fit is refused as a call.
    got = _refusal(lambda: chime.batch_create_attendee(
        MeetingId=meeting_id, Attendees=[{"ExternalUserId": late[2]}, {"ExternalUserId": person("x")}]
    ))
    assert got == ("LimitExceededException", FULL_MESSAGE), f"batch to a full meeting answered {got!r}"
    final = _external_ids(chime, meeting_id)
    assert sorted(final) == sorted(full), (
        f"a refused batch changed a full meeting from {len(full)} to {len(final)} attendee(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
