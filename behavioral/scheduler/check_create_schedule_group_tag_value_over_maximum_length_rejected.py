"""create-schedule-group-tag-value-over-maximum-length-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-group-tag-value-over-maximum-length-rejected"
GROUP = "tagging"
SERVICES = ["scheduler"]


def _refused(call):
    """Code and message of the ClientError ``call`` raises; raises AssertionError if it succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the service answered {answer!r}")


def _delete_group_later(sch, name):
    def _undo() -> None:
        try:
            sch.delete_schedule_group(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A schedule group tag value may be 256 characters long; at 257 characters
    CreateScheduleGroup refuses the request and no group is created.
    """
    scheduler = ctx.client("scheduler")
    unchecked = ctx.client("scheduler", config=Config(parameter_validation=False))

    full_value = "0123456789abcdef" * 16
    fits = ctx.unique_name("sim2real-tvl-fit-")
    ctx.on_cleanup(_delete_group_later(scheduler, fits))
    arn = scheduler.create_schedule_group(
        Name=fits, Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "payload", "Value": full_value}]
    )["ScheduleGroupArn"]
    stored = {
        t["Key"]: t["Value"] for t in scheduler.list_tags_for_resource(ResourceArn=arn)["Tags"]
    }
    assert stored.get("payload") == full_value, (
        f"a 256-character tag value was stored as {stored.get('payload')!r}"
    )

    over_value = full_value + "x"
    spills = ctx.unique_name("sim2real-tvl-over-")
    ctx.on_cleanup(_delete_group_later(scheduler, spills))
    answer = _refused(lambda: unchecked.create_schedule_group(
        Name=spills,
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "payload", "Value": over_value}],
    ))
    assert answer == (
        "ValidationException",
        f"1 validation error detected: Value '{over_value}' at 'tags.2.member.value' failed to "
        "satisfy constraint: Member must have length less than or equal to 256",
    ), f"a 257-character tag value got {answer!r}"

    after = _refused(lambda: scheduler.get_schedule_group(Name=spills))
    assert after == ("ResourceNotFoundException", f"Schedule group {spills} does not exist."), (
        f"the refused group reads back as {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
