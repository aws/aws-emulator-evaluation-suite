"""list-attendees-next-token-chain-ends-without-token."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-attendees-next-token-chain-ends-without-token"
GROUP = "pagination"
SERVICES = ["chime-sdk-meetings"]

_GUID = re.compile(r"^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$")
_SEATS = 5
_PAGE = 2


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


def _walk(chime, meeting_id: str, size: int) -> list[dict]:
    """Every page of the meeting's attendee chain at ``size``, following NextToken to its end."""
    pages: list[dict] = []
    token = None
    while True:
        kwargs = {"MeetingId": meeting_id, "MaxResults": size}
        if token:
            kwargs["NextToken"] = token
        page = chime.list_attendees(**kwargs)
        pages.append(page)
        token = page.get("NextToken")
        if not token:
            return pages
        if len(pages) > _SEATS + 2:
            raise AssertionError(
                f"the chain at MaxResults={size} still carried a NextToken after {len(pages)} "
                f"pages over {_SEATS} attendees"
            )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Following each page's NextToken lists every attendee once and ends on a page without one;
    a NextToken read twice returns the same page, and one page of 100 holds all with no token.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_meeting-chime_ListAttendees.html
    """
    chime = ctx.client("chime-sdk-meetings")
    meeting_id = chime.create_meeting(
        ClientRequestToken=ctx.unique_name("sim2real-tok-"),
        MediaRegion=ctx.region,
        ExternalMeetingId=ctx.unique_name("sim2real-chain-"),
    )["Meeting"]["MeetingId"]
    ctx.on_cleanup(
        _teardown(lambda: chime.delete_meeting(MeetingId=meeting_id), "NotFoundException")
    )
    assert _GUID.match(meeting_id), (
        f"CreateMeeting returned a MeetingId of length {len(meeting_id)} that is not a GUID"
    )

    batch = chime.batch_create_attendee(
        MeetingId=meeting_id,
        Attendees=[
            {"ExternalUserId": ctx.unique_name(f"sim2real-row{n}-")} for n in range(_SEATS)
        ],
    )
    assert batch.get("Errors", []) == [], f"BatchCreateAttendee reported errors: {batch['Errors']!r}"
    malformed = [a["AttendeeId"] for a in batch["Attendees"] if not _GUID.match(a["AttendeeId"])]
    assert not malformed, (
        f"BatchCreateAttendee returned {len(malformed)} AttendeeId(s) that are not GUIDs"
    )
    created = {a["AttendeeId"] for a in batch["Attendees"]}
    assert len(created) == _SEATS, f"{_SEATS} seats produced {len(created)} distinct AttendeeIds"

    pages = _walk(chime, meeting_id, _PAGE)
    sizes = [len(p["Attendees"]) for p in pages]
    listed = [a["AttendeeId"] for p in pages for a in p["Attendees"]]
    assert len(pages) >= -(-_SEATS // _PAGE), (
        f"{_SEATS} attendees at MaxResults={_PAGE} came back in {len(pages)} page(s): {sizes!r}"
    )
    assert all(s <= _PAGE for s in sizes), f"a page exceeded MaxResults={_PAGE}: {sizes!r}"
    assert all(p.get("NextToken") for p in pages[:-1]) and "NextToken" not in pages[-1], (
        f"tokens per page {[bool(p.get('NextToken')) for p in pages]!r}: "
        "every page but the last carries one"
    )
    assert len(listed) == len(set(listed)), f"an attendee repeated across pages: sizes {sizes!r}"
    assert set(listed) == created, (
        f"the chain listed {len(set(listed))} attendees, {len(created & set(listed))} of the "
        f"{_SEATS} created"
    )

    token = pages[0]["NextToken"]
    replay_a = chime.list_attendees(MeetingId=meeting_id, MaxResults=_PAGE, NextToken=token)
    replay_b = chime.list_attendees(MeetingId=meeting_id, MaxResults=_PAGE, NextToken=token)
    ids_a = [a["AttendeeId"] for a in replay_a["Attendees"]]
    ids_b = [a["AttendeeId"] for a in replay_b["Attendees"]]
    original = [a["AttendeeId"] for a in pages[1]["Attendees"]]
    assert ids_a == ids_b == original, (
        f"the first NextToken resumed to {ids_a!r} then {ids_b!r}; the walk's second page "
        f"was {original!r}"
    )

    whole = _walk(chime, meeting_id, 100)
    assert len(whole) == 1, f"MaxResults=100 over {_SEATS} attendees took {len(whole)} pages"
    assert {a["AttendeeId"] for a in whole[0]["Attendees"]} == created, (
        f"one page of 100 listed {len(whole[0]['Attendees'])} attendees, expected {_SEATS}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
