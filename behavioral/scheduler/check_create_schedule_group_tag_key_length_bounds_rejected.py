"""create-schedule-group-tag-key-length-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-group-tag-key-length-bounds-rejected"
GROUP = "tagging"
SERVICES = ["scheduler"]


def _refusal(fn):
    """The (code, message) of the error ``fn`` raises; an accepted call raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {out!r}")


def _group_remover(sch, name):
    """Cleanup deleting schedule group ``name``; only its not-found code counts as gone."""

    def remove() -> None:
        try:
            sch.delete_schedule_group(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return remove


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateScheduleGroup takes a tag key of exactly 128 characters, and refuses a key of
    129 characters or an empty key without creating the group.
    """
    sch = ctx.client("scheduler")
    # Client-side validation off, so the empty and over-long keys reach the service itself.
    raw = ctx.client("scheduler", config=Config(parameter_validation=False))

    longest_key = "Ab" * 64
    kept_name = ctx.unique_name("sim2real-tkb-ok-")
    ctx.on_cleanup(_group_remover(sch, kept_name))
    made = sch.create_schedule_group(
        Name=kept_name,
        Tags=[{"Key": longest_key, "Value": "boundary"}, {"Key": "sim2real", "Value": CHECK}],
    )
    listed = sch.list_tags_for_resource(ResourceArn=made["ScheduleGroupArn"])["Tags"]
    pairs = {t["Key"]: t["Value"] for t in listed}
    assert pairs == {longest_key: "boundary", "sim2real": CHECK}, (
        f"the group made with a 128-character tag key lists tags {pairs!r}"
    )

    too_long = longest_key + "c"
    long_name = ctx.unique_name("sim2real-tkb-long-")
    ctx.on_cleanup(_group_remover(sch, long_name))
    got = _refusal(lambda: raw.create_schedule_group(
        Name=long_name,
        Tags=[{"Key": too_long, "Value": "boundary"}, {"Key": "sim2real", "Value": CHECK}],
    ))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'tags.1.member.key' failed to "
        "satisfy constraint: Member must have length less than or equal to 128",
    ), f"a 129-character tag key was answered with {got!r}"

    empty_name = ctx.unique_name("sim2real-tkb-empty-")
    ctx.on_cleanup(_group_remover(sch, empty_name))
    got = _refusal(lambda: raw.create_schedule_group(
        Name=empty_name,
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "", "Value": "boundary"}],
    ))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '' at 'tags.2.member.key' failed to "
        "satisfy constraint: Member must have length greater than or equal to 1",
    ), f"an empty tag key was answered with {got!r}"

    for refused in (long_name, empty_name):
        got = _refusal(lambda n=refused: sch.get_schedule_group(Name=n))
        assert got == ("ResourceNotFoundException", f"Schedule group {refused} does not exist."), (
            f"a group whose tags were refused reads back as {got!r}"
        )

    state = sch.get_schedule_group(Name=kept_name)["State"]
    assert state == "ACTIVE", f"the accepted group is in state {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
