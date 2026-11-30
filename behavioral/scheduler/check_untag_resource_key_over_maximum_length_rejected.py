"""untag-resource-key-over-maximum-length-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-key-over-maximum-length-rejected"
GROUP = "tagging"
SERVICES = ["scheduler"]


def _expect_error(fn):
    """``(code, message)`` raised by ``fn``. A call that goes through is a failure of its own."""
    try:
        response = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was not refused: {response!r}")


def _tags_of(sch, arn) -> dict:
    return {t["Key"]: t["Value"] for t in sch.list_tags_for_resource(ResourceArn=arn)["Tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource refuses a key list holding a 129-character key and removes nothing,
    even the valid key beside it; the same request without that key removes the tag.
    """
    sch = ctx.client("scheduler")
    lax = ctx.client("scheduler", config=Config(parameter_validation=False))

    name = ctx.unique_name("sim2real-untag-len-")

    def _remove_group() -> None:
        try:
            sch.delete_schedule_group(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    arn = sch.create_schedule_group(
        Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "tier", "Value": "gold"}]
    )["ScheduleGroupArn"]
    ctx.on_cleanup(_remove_group)

    oversized = "k" * 129
    got = _expect_error(lambda: lax.untag_resource(ResourceArn=arn, TagKeys=["tier", oversized]))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '[tier, {oversized}]' at 'tagKeys' failed to "
        "satisfy constraint: Member must satisfy constraint: "
        "[Member must have length less than or equal to 128, Member must have length greater "
        "than or equal to 1]",
    ), f"an untag request with a 129-character key got {got!r}"

    kept = _tags_of(sch, arn)
    assert kept == {"sim2real": CHECK, "tier": "gold"}, (
        f"the refused untag request changed the group's tags to {kept!r}"
    )

    sch.untag_resource(ResourceArn=arn, TagKeys=["tier"])
    left = _tags_of(sch, arn)
    assert left == {"sim2real": CHECK}, f"after untagging 'tier' the group has tags {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
