"""create-meeting-reserved-aws-prefix-external-id-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-meeting-reserved-aws-prefix-external-id-rejected"
GROUP = "validation"
SERVICES = ["chime-sdk-meetings"]

_ID_FORM = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_RESERVED = ("BadRequestException", "Validation error for ExternalMeetingId, prefix 'aws:' is reserved.")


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


def _attempt(chime, ctx, token, external_id):
    """CreateMeeting with ``external_id``: ('ok', MeetingId) or (code, message) when refused."""
    try:
        meeting = chime.create_meeting(
            ClientRequestToken=token,
            MediaRegion=ctx.region,
            ExternalMeetingId=external_id,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Meeting"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    meeting_id = meeting["MeetingId"]
    ctx.on_cleanup(_teardown(lambda m=meeting_id: chime.delete_meeting(MeetingId=m), "NotFoundException"))
    return "ok", meeting_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateMeeting refuses an ExternalMeetingId that starts with the reserved aws: prefix
    in any letter case and records nothing under the request's token, while a neighbouring
    prefix creates a readable meeting.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_meeting-chime_CreateMeeting.html
    """
    chime = ctx.client("chime-sdk-meetings")
    suffix = ctx.unique_name("sim2real-ext-")

    control_id = f"aws-{suffix}"
    outcome, meeting_id = _attempt(chime, ctx, ctx.unique_name("sim2real-req-"), control_id)
    assert outcome == "ok", f"the neighbouring id was refused with {(outcome, meeting_id)!r}"
    assert _ID_FORM.fullmatch(meeting_id), f"the control MeetingId is not a GUID (length {len(meeting_id)})"
    stored = chime.get_meeting(MeetingId=meeting_id)["Meeting"]["ExternalMeetingId"]
    assert stored == control_id, f"the control meeting stores ExternalMeetingId {stored!r}, expected {control_id!r}"

    tokens = {}
    for prefix in ("aws:", "AWS:", "Aws:"):
        tokens[prefix] = ctx.unique_name("sim2real-req-")
        got = _attempt(chime, ctx, tokens[prefix], f"{prefix}{suffix}")
        assert got == _RESERVED, f"ExternalMeetingId with prefix {prefix!r} answered {got!r}, expected {_RESERVED!r}"

    # A meeting kept under a refused request's token would come back from a retry of that token.
    seen = {meeting_id}
    for n, (prefix, token) in enumerate(tokens.items()):
        retry_id = f"retry{n}-{suffix}"
        outcome, retried = _attempt(chime, ctx, token, retry_id)
        assert outcome == "ok", f"the retry under the {prefix!r} token was refused with {(outcome, retried)!r}"
        assert _ID_FORM.fullmatch(retried), f"the {prefix!r} retry MeetingId is not a GUID (length {len(retried)})"
        assert retried not in seen, f"the retry under the {prefix!r} token returned an earlier meeting"
        seen.add(retried)
        kept = chime.get_meeting(MeetingId=retried)["Meeting"]["ExternalMeetingId"]
        assert kept == retry_id, f"the {prefix!r} token resolves to a meeting with ExternalMeetingId {kept!r}, expected {retry_id!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
