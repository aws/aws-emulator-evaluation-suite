"""replica-named-as-primary-meeting-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replica-named-as-primary-meeting-rejected"
GROUP = "replica-meetings"
SERVICES = ["chime-sdk-meetings"]

_ID_FORM = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_NOT_A_PRIMARY = ("BadRequestException", "Invalid primary meeting")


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


def _create(chime, ctx, token, **extra):
    """CreateMeeting under ``token``: ('ok', MeetingId) or (code, message) when refused."""
    try:
        meeting_id = chime.create_meeting(
            ClientRequestToken=token,
            MediaRegion=ctx.region,
            ExternalMeetingId=ctx.unique_name("sim2real-tier-"),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
            **extra,
        )["Meeting"]["MeetingId"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    ctx.on_cleanup(_teardown(lambda m=meeting_id: chime.delete_meeting(MeetingId=m), "NotFoundException"))
    return "ok", meeting_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateMeeting refuses a replica's MeetingId as PrimaryMeetingId, so replicas never chain,
    and keeps nothing under that request's token, while the primary's id makes a second replica.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/dg/media-replication.html
    """
    chime = ctx.client("chime-sdk-meetings")
    outcome, primary = _create(chime, ctx, ctx.unique_name("sim2real-tier-"))
    assert outcome == "ok", f"the primary meeting was refused with {(outcome, primary)!r}"
    assert _ID_FORM.fullmatch(primary), f"the primary MeetingId is not a GUID (length {len(primary)})"
    outcome, replica = _create(chime, ctx, ctx.unique_name("sim2real-tier-"), PrimaryMeetingId=primary)
    assert outcome == "ok", f"the first replica was refused with {(outcome, replica)!r}"
    assert _ID_FORM.fullmatch(replica), f"the replica MeetingId is not a GUID (length {len(replica)})"

    token = ctx.unique_name("sim2real-tier-")
    got = _create(chime, ctx, token, PrimaryMeetingId=replica)
    assert got == _NOT_A_PRIMARY, f"a replica named as primary answered {got!r}, expected {_NOT_A_PRIMARY!r}"

    # The legal neighbour: the same token, now naming the real primary, makes a replica of it.
    outcome, second = _create(chime, ctx, token, PrimaryMeetingId=primary)
    assert outcome == "ok", f"the replica of the primary was refused with {(outcome, second)!r}"
    assert _ID_FORM.fullmatch(second), f"the second replica MeetingId is not a GUID (length {len(second)})"
    assert second not in (primary, replica), "the second replica reused an existing MeetingId"
    linked = chime.get_meeting(MeetingId=second)["Meeting"].get("PrimaryMeetingId")
    assert linked == primary, f"the second replica reports PrimaryMeetingId {linked!r}, expected the primary's id"
    first = chime.get_meeting(MeetingId=replica)["Meeting"].get("PrimaryMeetingId")
    assert first == primary, f"the first replica now reports PrimaryMeetingId {first!r}, expected the primary's id"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
