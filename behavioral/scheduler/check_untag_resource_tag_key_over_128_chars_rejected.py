"""untag-resource-tag-key-over-128-chars-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-tag-key-over-128-chars-rejected"
GROUP = "tagging"
SERVICES = ["scheduler"]


def _refusal(call):
    """(code, message) the refused ``call`` returns; raises when the call is accepted."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted instead of refused: {accepted!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _keys(scheduler, arn) -> dict:
    return {t["Key"]: t["Value"] for t in scheduler.list_tags_for_resource(ResourceArn=arn)["Tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource refuses a tag key longer than 128 characters and removes nothing,
    while the same call naming a 128-character key removes exactly that tag.
    """
    scheduler = ctx.client("scheduler")
    # Client-side checks off so the length bound is enforced by the service itself.
    raw = ctx.client("scheduler", config=Config(parameter_validation=False))

    group = ctx.unique_name("sim2real-untagkey-")
    longest = "u" * 128
    too_long = "u" * 129
    arn = scheduler.create_schedule_group(
        Name=group,
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": longest, "Value": "edge"}],
    )["ScheduleGroupArn"]
    ctx.on_cleanup(
        _teardown(lambda: scheduler.delete_schedule_group(Name=group), "ResourceNotFoundException")
    )

    before = _keys(scheduler, arn)
    assert before == {"sim2real": CHECK, longest: "edge"}, f"tags after create were {before!r}"

    code, message = _refusal(lambda: raw.untag_resource(ResourceArn=arn, TagKeys=[too_long]))
    expected = (
        f"1 validation error detected: Value '[{too_long}]' at 'tagKeys' failed to satisfy "
        "constraint: Member must satisfy constraint: [Member must have length less than or "
        "equal to 128, Member must have length greater than or equal to 1]"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a 129-character key gave {(code, message)!r}, expected {('ValidationException', expected)!r}"
    )

    after_refusal = _keys(scheduler, arn)
    assert after_refusal == before, f"the refused untag changed the tags to {after_refusal!r}"

    raw.untag_resource(ResourceArn=arn, TagKeys=[longest])
    after_untag = _keys(scheduler, arn)
    assert after_untag == {"sim2real": CHECK}, (
        f"untagging the 128-character key left {after_untag!r}, expected only the sim2real tag"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
