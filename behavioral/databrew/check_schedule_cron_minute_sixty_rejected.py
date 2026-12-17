"""schedule-cron-minute-sixty-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "schedule-cron-minute-sixty-rejected"
GROUP = "schedules"
SERVICES = ["databrew"]


def _refusal(call):
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _gone(undo, *missing):
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return go


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A schedule's cron Minutes field takes 0-59: minute 60 is refused and creates nothing, and
    the same name with minute 59 is then accepted and listed with the expression it was given.

    Reference: https://docs.aws.amazon.com/databrew/latest/dg/jobs.recipe.html
    """
    brew = ctx.client("databrew")
    name = ctx.unique_name("sim2real-behav-brew-sch-")
    past = "cron(60 12 * * ? *)"
    edge = "cron(59 12 * * ? *)"

    got = _refusal(lambda: brew.create_schedule(Name=name, CronExpression=past,
                                                Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_gone(lambda: brew.delete_schedule(Name=name), "ResourceNotFoundException"))
    assert got == ("ValidationException", f"Invalid schedule cron expression: {past}"), (
        f"a cron with minute 60 was answered {got!r}"
    )
    absent = _refusal(lambda: brew.describe_schedule(Name=name))
    assert absent == ("ResourceNotFoundException", f"Schedule {name} not found"), (
        f"the refused schedule must not exist; DescribeSchedule answered {absent!r}"
    )

    brew.create_schedule(Name=name, CronExpression=edge, Tags={"sim2real": CHECK})
    listed = {s["Name"]: s["CronExpression"]
              for p in brew.get_paginator("list_schedules").paginate() for s in p["Schedules"]}
    assert listed.get(name) == edge, (
        f"ListSchedules shows {listed.get(name)!r} for the accepted schedule, expected {edge!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
