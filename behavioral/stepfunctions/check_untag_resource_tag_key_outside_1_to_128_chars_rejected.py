"""untag-resource-tag-key-outside-1-to-128-chars-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-tag-key-outside-1-to-128-chars-rejected"
GROUP = "tagging-validation"
SERVICES = ["stepfunctions"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted instead of refused: {result!r}")


def _tag_map(sfn, arn: str) -> dict[str, str]:
    return {t["key"]: t["value"] for t in sfn.list_tags_for_resource(resourceArn=arn)["tags"]}


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """UntagResource refuses a tag key of 0 or 129 characters, removing nothing, even beside a
    valid key in the same call, and removes a 128-character key.
    """
    sfn = ctx.client("stepfunctions")
    raw_sfn = ctx.client("stepfunctions", config=Config(parameter_validation=False))

    longest = "k" * 128
    too_long = "k" * 129
    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-untag-bounds-"),
        tags=[
            {"key": "sim2real", "value": CHECK},
            {"key": longest, "value": "at-limit"},
            {"key": "retained", "value": "stays"},
        ],
    )["activityArn"]
    ctx.on_cleanup(
        _teardown(lambda a=activity_arn: sfn.delete_activity(activityArn=a), "ActivityDoesNotExist")
    )

    before = _tag_map(sfn, activity_arn)
    assert before.get(longest) == "at-limit", f"the 128-character key was not stored: {before!r}"

    got = _refusal(
        lambda: raw_sfn.untag_resource(resourceArn=activity_arn, tagKeys=[longest, too_long])
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '[{longest}, {too_long}]' at 'tagKeys' failed to "
        "satisfy constraint: Member must satisfy constraint: "
        "[Member must have length less than or equal to 128, "
        "Member must have length greater than or equal to 1]",
    )
    assert got == expected, f"a 129-character key was refused with {got!r}, expected {expected!r}"

    got = _refusal(lambda: raw_sfn.untag_resource(resourceArn=activity_arn, tagKeys=[""]))
    expected = (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'tagKeys' failed to satisfy constraint: "
        "Member must satisfy constraint: [Member must have length less than or equal to 128, "
        "Member must have length greater than or equal to 1]",
    )
    assert got == expected, f"an empty key was refused with {got!r}, expected {expected!r}"

    unchanged = _tag_map(sfn, activity_arn)
    assert unchanged == before, (
        f"refused untag calls changed the tags from {before!r} to {unchanged!r}"
    )

    sfn.untag_resource(resourceArn=activity_arn, tagKeys=[longest])
    expected_after = {k: v for k, v in before.items() if k != longest}
    for attempt in range(8):
        after = _tag_map(sfn, activity_arn)
        if after == expected_after:
            break
        time.sleep(min(2**attempt, 8))
    assert after == expected_after, (
        f"removing the 128-character key left {after!r}, expected {expected_after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
