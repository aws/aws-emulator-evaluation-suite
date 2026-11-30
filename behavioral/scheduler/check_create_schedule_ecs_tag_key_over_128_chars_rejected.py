"""create-schedule-ecs-tag-key-over-128-chars-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-ecs-tag-key-over-128-chars-rejected"
GROUP = "validation"
SERVICES = ["scheduler"]


def _teardown(undo, *not_found: str):
    """A cleanup callable: not-found means already gone, any other failure propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assumable_role(ctx, iam, taskdef_arn: str) -> str:
    """Create a role trusted by Scheduler, allowed to run the given task definition only."""
    role = ctx.unique_name("sim2real-sched-ecstag-role-")
    principal = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "scheduler.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(principal),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["ecs:RunTask", "ecs:TagResource"], "Resource": "*",
             "Condition": {"ArnLike": {"ecs:task-definition": taskdef_arn}}}
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="tagged-run", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="tagged-run"), "NoSuchEntity")
    )
    return arn


def _once_role_accepted(call):
    """Repeat ``call`` with growing pauses, at most 8 times, while the fresh role is rejected."""
    nap = 2.0
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 7 or err["Code"] != "ValidationException" or "role" not in err["Message"].lower():
                raise
            time.sleep(nap)
            nap = min(nap * 2, 20.0)
    raise AssertionError("fresh role was never accepted")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A tag key in an ECS target's Tags may be up to 128 characters: a 128-character key is stored
    and read back intact, and a 129-character key is refused with no schedule created.
    """
    sch = ctx.client("scheduler")
    family = ctx.unique_name("sim2real-sched-ecstag-td-")
    taskdef_arn = f"arn:aws:ecs:{ctx.region}:{ctx.account}:task-definition/{family}:3"
    cluster_arn = f"arn:aws:ecs:{ctx.region}:{ctx.account}:cluster/{ctx.unique_name('sim2real-sched-ecstag-')}"
    role_arn = _assumable_role(ctx, ctx.client("iam"), taskdef_arn)

    start = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=10)

    def with_tag_key(key: str) -> dict:
        return {
            "ScheduleExpression": f"at({start:%Y-%m-%dT%H:%M:%S})",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "State": "DISABLED",
            "Target": {
                "Arn": cluster_arn,
                "RoleArn": role_arn,
                "EcsParameters": {
                    "TaskDefinitionArn": taskdef_arn,
                    "LaunchType": "EC2",
                    "Tags": [{key: "team-a"}],
                },
            },
        }

    longest = "k" * 127 + "Z"
    one_more = longest + "z"

    fits = ctx.unique_name("sim2real-sched-ecstag-ok-")
    _once_role_accepted(lambda: sch.create_schedule(Name=fits, **with_tag_key(longest)))
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=fits), "ResourceNotFoundException"))
    stored = sch.get_schedule(Name=fits)["Target"]["EcsParameters"].get("Tags")
    assert stored == [{longest: "team-a"}], (
        f"stored ECS tags have keys of lengths {[len(k) for t in stored or [] for k in t]!r}, "
        "expected one 128-character key mapped to 'team-a'"
    )

    overlong = ctx.unique_name("sim2real-sched-ecstag-bad-")
    try:
        made = sch.create_schedule(Name=overlong, **with_tag_key(one_more))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=overlong), "ResourceNotFoundException"))
        raise AssertionError(f"a 129-character ECS tag key was accepted: {made!r}")
    expected = ("ValidationException", "ECS tag key must not exceed 128 characters.")
    assert got == expected, f"expected {expected!r}, got {got!r}"

    try:
        sch.get_schedule(Name=overlong)
    except ClientError as exc:
        missing = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("GetSchedule found the schedule whose create was refused")
    assert missing == ("ResourceNotFoundException", f"Schedule {overlong} does not exist."), (
        f"GetSchedule of the refused name answered {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
