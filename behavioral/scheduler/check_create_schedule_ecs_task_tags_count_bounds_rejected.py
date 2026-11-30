"""create-schedule-ecs-task-tags-count-bounds-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-ecs-task-tags-count-bounds-rejected"
GROUP = "negative-classes"
SERVICES = ["scheduler"]

_TRUST_LAG = (
    "ValidationException",
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role.",
)


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _scheduler_principal_role(ctx, iam):
    """Create a role only scheduler.amazonaws.com may assume and return its ARN."""
    name = ctx.unique_name("sim2real-tt-role-")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    made = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(policy),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return made["Role"]["Arn"]


def _result(call):
    """('ok', response) or (code, message); retries only while the new role's trust is unseen."""
    for attempt in range(8):
        try:
            return "ok", call()
        except ClientError as err:
            got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
            if got != _TRUST_LAG:
                return got
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"the role was still not assumable: {_TRUST_LAG!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateSchedule stores an ECS target's task Tags list of 0 or 50 entries as sent, and
    refuses 51 entries with a length error, storing no schedule.
    """
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")
    role_arn = _scheduler_principal_role(ctx, iam)
    arn_base = f"arn:aws:ecs:{ctx.region}:{ctx.account}"
    task_tags = [{f"key{i:02d}": f"value{i:02d}"} for i in range(51)]

    def _create(name, entries):
        return sch.create_schedule(
            Name=name,
            ScheduleExpression="rate(14 days)",
            FlexibleTimeWindow={"Mode": "OFF"},
            State="DISABLED",
            Target={
                "Arn": f"{arn_base}:cluster/{name}",
                "RoleArn": role_arn,
                "EcsParameters": {
                    "TaskDefinitionArn": f"{arn_base}:task-definition/{name}:2",
                    "Tags": entries,
                },
            },
        )

    over = ctx.unique_name("sim2real-tt-over-")
    got = _result(lambda: _create(over, task_tags))
    if got[0] == "ok":
        ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=over), "ResourceNotFoundException"))
    want_tail = (
        "at 'target.ecsParameters.tags' failed to satisfy constraint: "
        "Member must have length less than or equal to 50"
    )
    shown = "[" + ", ".join("{" + f"{k}={v}" + "}" for t in task_tags for k, v in t.items()) + "]"
    want = ("ValidationException", f"1 validation error detected: Value '{shown}' {want_tail}")
    assert got == want, f"51 task tags gave {got!r}, expected {want!r}"
    try:
        sch.get_schedule(Name=over)
        after = ("ok", None)
    except ClientError as err:
        after = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    assert after == ("ResourceNotFoundException", f"Schedule {over} does not exist."), (
        f"GetSchedule after refusing 51 task tags gave {after!r}"
    )

    for count in (50, 0):
        name = ctx.unique_name(f"sim2real-tt-{count}-")
        made = _result(lambda n=name, c=count: _create(n, task_tags[:c]))
        assert made[0] == "ok", f"{count} task tags were refused: {made!r}"
        ctx.on_cleanup(_teardown(lambda n=name: sch.delete_schedule(Name=n),
                                 "ResourceNotFoundException"))
        stored = sch.get_schedule(Name=name)["Target"]["EcsParameters"].get("Tags")
        assert stored == task_tags[:count], (
            f"GetSchedule returned {stored!r} for {count} task tags sent"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
