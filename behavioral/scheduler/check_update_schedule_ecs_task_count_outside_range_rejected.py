"""update-schedule-ecs-task-count-outside-range-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-ecs-task-count-outside-range-rejected"
GROUP = "negative-classes"
SERVICES = ["scheduler"]

_TRUST_PENDING = "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."


def _undo(fn, *missing):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return run_undo


def _queue_target(ctx):
    """An own queue plus an own role Scheduler may assume to send to it, as a schedule Target."""
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-ecstc-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]
    role_name = ctx.unique_name("sim2real-behav-ecstc-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    send = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="send-to-own-queue",
                        PolicyDocument=json.dumps(send))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(
        RoleName=role_name, PolicyName="send-to-own-queue"), "NoSuchEntity"))
    return {"Arn": queue_arn, "RoleArn": role_arn}


def _once_trusted(call):
    """Run ``call``, retrying with backoff only while the new role's trust is still propagating."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"].get("Message") != _TRUST_PENDING or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _refusal(call, on_success):
    """The (code, message) ``call`` is refused with; a success is cleaned up and then fails."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    on_success()
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateSchedule refuses an EcsParameters.TaskCount of 0 or 11 on its range bound and leaves the
    schedule as it was; counts 1 and 10 clear the range and are refused only because the target
    is a queue, and the same update without EcsParameters applies.
    """
    sch = ctx.client("scheduler", config=Config(parameter_validation=False))
    target = _queue_target(ctx)
    task_def = f"arn:aws:ecs:{ctx.region}:{ctx.account}:task-definition/sim2real-behav-ecstc-td:1"
    name = ctx.unique_name("sim2real-behav-ecstc-sched-")
    common = {"Name": name, "ScheduleExpression": "rate(7 days)",
              "FlexibleTimeWindow": {"Mode": "OFF"}, "State": "DISABLED"}

    _once_trusted(lambda: sch.create_schedule(Target=target, Description="as created", **common))
    ctx.on_cleanup(_undo(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))

    def _with_count(count):
        ecs = {"TaskDefinitionArn": task_def, "TaskCount": count}
        return lambda: sch.update_schedule(
            Target={**target, "EcsParameters": ecs}, Description=f"count {count}", **common)

    bounds = {
        0: "greater than or equal to 1",
        11: "less than or equal to 10",
    }
    for count, bound in bounds.items():
        got = _refusal(_with_count(count), lambda: None)
        want = ("ValidationException",
                f"1 validation error detected: Value '{count}' at 'target.ecsParameters.taskCount' "
                f"failed to satisfy constraint: Member must have value {bound}")
        assert got == want, f"TaskCount {count}: expected {want!r}, got {got!r}"

    for count in (1, 10):
        got = _refusal(_with_count(count), lambda: None)
        want = ("ValidationException", "Parameters EcsParameters not supported for the target.")
        assert got == want, f"in-range TaskCount {count}: expected {want!r}, got {got!r}"

    kept = sch.get_schedule(Name=name)
    assert kept.get("Description") == "as created", (
        f"refused updates changed Description to {kept.get('Description')!r}"
    )
    assert "EcsParameters" not in kept["Target"], (
        f"refused updates left EcsParameters on the target: {kept['Target'].get('EcsParameters')!r}"
    )

    sch.update_schedule(Target=target, Description="updated", **common)
    applied = sch.get_schedule(Name=name)
    assert applied.get("Description") == "updated", (
        f"the update without EcsParameters read back Description {applied.get('Description')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
