"""schedule-group-tag-value-length-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "schedule-group-tag-value-length-bounds-rejected"
GROUP = "group-tag-limits"
SERVICES = ["scheduler"]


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


def _rejection(fn):
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to fail, it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateScheduleGroup keeps a 256-character tag value and refuses 257 characters and an
    empty value with a ValidationException naming the tag, creating no group for either.
    """
    sched = ctx.client("scheduler")
    unvalidated = ctx.client("scheduler", config=Config(parameter_validation=False))

    keeper = ctx.unique_name("sim2real-sgtagval-")
    full = ("t" + keeper + "u" * 256)[:256]
    arn = sched.create_schedule_group(
        Name=keeper, Tags=[{"Key": "sim2real", "Value": full}]
    )["ScheduleGroupArn"]
    ctx.on_cleanup(_teardown(
        lambda: sched.delete_schedule_group(Name=keeper), "ResourceNotFoundException"
    ))
    listed = sched.list_tags_for_resource(ResourceArn=arn)["Tags"]
    assert listed == [{"Key": "sim2real", "Value": full}], (
        f"a 256-character tag value was listed as {listed!r}"
    )

    for value, client, rule in (
        (full + "z", sched, "less than or equal to 256"),
        ("", unvalidated, "greater than or equal to 1"),
    ):
        name = ctx.unique_name("sim2real-sgtagval-bad-")
        # Registered before the call, so a group a target wrongly creates is still removed.
        ctx.on_cleanup(_teardown(
            lambda n=name: sched.delete_schedule_group(Name=n), "ResourceNotFoundException"
        ))
        got = _rejection(lambda n=name, v=value, c=client: c.create_schedule_group(
            Name=n, Tags=[{"Key": "sim2real", "Value": v}]
        ))
        want = (
            "ValidationException",
            f"1 validation error detected: Value '{value}' at 'tags.1.member.value' failed to "
            f"satisfy constraint: Member must have length {rule}",
        )
        assert got == want, f"a {len(value)}-character tag value got {got!r}, not {want!r}"
        got = _rejection(lambda n=name: sched.get_schedule_group(Name=n))
        want = ("ResourceNotFoundException", f"Schedule group {name} does not exist.")
        assert got == want, f"the refused group read back as {got!r}, not {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
