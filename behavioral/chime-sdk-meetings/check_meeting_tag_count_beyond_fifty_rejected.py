"""meeting-tag-count-beyond-fifty-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "meeting-tag-count-beyond-fifty-rejected"
GROUP = "tagging"
SERVICES = ["chime-sdk-meetings"]

_LIMIT = 50
_TAG_REFUSED = ("BadRequestException", f"The resultant tag set must not have more than {_LIMIT} user tags.")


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


def _tag_set(n):
    """``n`` tags: the sim2real marker plus labelled keys."""
    return [{"Key": "sim2real", "Value": CHECK}] + [
        {"Key": f"label-{i:02d}", "Value": f"value-{i:02d}"} for i in range(1, n)
    ]


def _as_dict(tag_list):
    return {t["Key"]: t["Value"] for t in tag_list}


def _settled_tags(chime, arn, want, ctx):
    """Poll ListTagsForResource until it shows ``want``; raise when it never does."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        seen = _as_dict(chime.list_tags_for_resource(ResourceARN=arn)["Tags"])
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"the meeting lists {len(seen)} tags {sorted(seen)!r}, expected {sorted(want)!r}")
        time.sleep(2)


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A meeting holds at most 50 tags: CreateMeeting takes 50 and refuses 51, and TagResource
    refuses a new key on a full meeting, leaving its tags as they were, but rewrites a held key.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_meeting-chime_CreateMeeting.html
    """
    chime = ctx.client("chime-sdk-meetings")
    full = _tag_set(_LIMIT)
    meeting = chime.create_meeting(
        ClientRequestToken=ctx.unique_name("sim2real-tags-"),
        MediaRegion=ctx.region,
        ExternalMeetingId=ctx.unique_name("sim2real-tags-"),
        Tags=full,
    )["Meeting"]
    meeting_id = meeting["MeetingId"]
    ctx.on_cleanup(_teardown(lambda: chime.delete_meeting(MeetingId=meeting_id), "NotFoundException"))
    arn = meeting["MeetingArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:chime:{re.escape(ctx.region)}:{ctx.account}:meeting/{re.escape(meeting_id)}", arn
    ), f"the MeetingArn does not name this meeting in this account and Region (length {len(arn)})"
    want = _as_dict(full)
    _settled_tags(chime, arn, want, ctx)

    extra = {"Key": "label-overflow", "Value": "one-too-many"}
    got = _refused(lambda: chime.tag_resource(ResourceARN=arn, Tags=[extra]))
    assert got == _TAG_REFUSED, f"TagResource past {_LIMIT} tags answered {got!r}, expected {_TAG_REFUSED!r}"

    rewritten = {"Key": "label-01", "Value": "rewritten"}
    chime.tag_resource(ResourceARN=arn, Tags=[rewritten])
    want["label-01"] = "rewritten"
    seen = _settled_tags(chime, arn, want, ctx)
    assert extra["Key"] not in seen, f"the refused key is listed with value {seen.get(extra['Key'])!r}"

    over = _tag_set(_LIMIT + 1)
    token = ctx.unique_name("sim2real-over-")

    def _create_over():
        made = chime.create_meeting(
            ClientRequestToken=token,
            MediaRegion=ctx.region,
            ExternalMeetingId=ctx.unique_name("sim2real-over-"),
            Tags=over,
        )["Meeting"]["MeetingId"]
        ctx.on_cleanup(_teardown(lambda: chime.delete_meeting(MeetingId=made), "NotFoundException"))
        return made

    listed = ", ".join(f"Tag(key={t['Key']}, value={t['Value']})" for t in over)
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '[{listed}]' at 'tags' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_LIMIT}",
    )
    got = _refused(_create_over)
    assert got == expected, f"CreateMeeting with {_LIMIT + 1} tags answered {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
