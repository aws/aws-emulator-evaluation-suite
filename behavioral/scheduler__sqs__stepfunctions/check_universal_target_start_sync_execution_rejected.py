"""universal-target-start-sync-execution-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "universal-target-start-sync-execution-rejected"
GROUP = "universal-target"
SERVICES = ["scheduler", "sqs", "stepfunctions"]

_ASYNC_ACTION = "arn:aws:scheduler:::aws-sdk:sfn:startExecution"
_SYNC_ACTION = "arn:aws:scheduler:::aws-sdk:sfn:startSyncExecution"
_SYNC_REFUSAL = (
    "ValidationException",
    "Invalid RequestJson provided. Reason StartSyncExecution API is not supported.",
)
_ROLE_NOT_ASSUMABLE = (
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
)
_LEAD_S = 20
_TAG = [{"Key": "sim2real", "Value": "sfn-sync-target"}]


def _budget(ctx, cap_s: float) -> float:
    """A wait's cap, held under the runner's remaining time."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx, principal: str, statements: list) -> str:
    """An IAM role trusting ``principal`` with an inline policy of ``statements``."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-sync-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]

    def drop() -> None:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(drop, "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="target-access",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    return arn


def _make_express_machine(ctx, role_arn: str, queue_url: str) -> str:
    """An EXPRESS state machine that forwards its input marker and execution id to the queue."""
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-xsvc-sync-")
    definition = {
        "StartAt": "Forward",
        "States": {
            "Forward": {
                "Type": "Task",
                "Resource": "arn:aws:states:::sqs:sendMessage",
                "Parameters": {
                    "QueueUrl": queue_url,
                    "MessageBody": {"marker.$": "$.marker", "execution.$": "$$.Execution.Id"},
                },
                "End": True,
            }
        },
    }
    delay = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, type="EXPRESS", roleArn=role_arn,
                definition=json.dumps(definition), tags=[{"key": "sim2real", "value": "1"}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    return arn


def _at_expression() -> str:
    when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=_LEAD_S)
    return f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})"


def _schedule_accepted(ctx, name: str, target: dict) -> None:
    """Create an ENABLED one-time schedule, retrying only the role-propagation refusal."""
    sch = ctx.client("scheduler")
    delay = 1.0
    for attempt in range(10):
        try:
            sch.create_schedule(
                Name=name, ScheduleExpression=_at_expression(), ScheduleExpressionTimezone="UTC",
                FlexibleTimeWindow={"Mode": "OFF"}, State="ENABLED", Target=target,
            )
            break
        except ClientError as exc:
            if exc.response["Error"].get("Message") != _ROLE_NOT_ASSUMABLE or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))


def _refused(ctx, name: str, target: dict) -> tuple[str, str]:
    """The (code, message) CreateSchedule answers; an acceptance is cleaned up, then raises."""
    sch = ctx.client("scheduler")
    try:
        made = sch.create_schedule(
            Name=name, ScheduleExpression=_at_expression(), ScheduleExpressionTimezone="UTC",
            FlexibleTimeWindow={"Mode": "OFF"}, State="ENABLED", Target=target,
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))
    raise AssertionError(f"CreateSchedule accepted a startSyncExecution target: {made!r}")


# timing:real-time — schedule: 20 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags("axis:rejection", "cap:c3", "cap:c4", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A universal target cannot run a Synchronous Express workflow: sfn:startSyncExecution is
    refused and no schedule exists, while sfn:startExecution with the same Input runs the Express
    machine, whose message reaches the queue.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/using-eventbridge-scheduler.html
    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-universal.html
    """
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-sync-"), tags={"sim2real": "sfn-sync-target"}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    machine_role = _make_role(ctx, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}
    ])
    machine_arn = _make_express_machine(ctx, machine_role, queue_url)
    # The role grants both actions, so a refusal can only come from the action itself.
    starter = _make_role(ctx, "scheduler.amazonaws.com", [
        {"Effect": "Allow", "Action": ["states:StartExecution", "states:StartSyncExecution"],
         "Resource": machine_arn}
    ])

    marker = ctx.unique_name("run-")
    request = json.dumps({"StateMachineArn": machine_arn, "Input": json.dumps({"marker": marker})})
    _schedule_accepted(ctx, ctx.unique_name("sim2real-xsvc-sync-ok-"), {
        "Arn": _ASYNC_ACTION, "RoleArn": starter, "Input": request,
    })

    refused_name = ctx.unique_name("sim2real-xsvc-sync-bad-")
    got = _refused(ctx, refused_name, {"Arn": _SYNC_ACTION, "RoleArn": starter, "Input": request})
    assert got == _SYNC_REFUSAL, (
        f"a startSyncExecution universal target was refused with {got!r}, expected {_SYNC_REFUSAL!r}"
    )
    try:
        leaked = sch.get_schedule(Name=refused_name)
    except ClientError as exc:
        missing = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"the refused schedule exists anyway: {leaked!r}")
    expected_missing = ("ResourceNotFoundException", f"Schedule {refused_name} does not exist.")
    assert missing == expected_missing, (
        f"reading the refused schedule gave {missing!r}, expected {expected_missing!r}"
    )

    bodies: list = []
    deadline = time.monotonic() + _budget(ctx, 150)
    while not bodies:
        if time.monotonic() > deadline:
            raise AssertionError("the startExecution schedule's Express run sent nothing in time")
        wait = int(max(1, min(10, deadline - time.monotonic())))
        got_msgs = sqs.receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=wait
        ).get("Messages", [])
        for msg in got_msgs:
            bodies.append(json.loads(msg["Body"]))
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    express_prefix = machine_arn.replace(":stateMachine:", ":express:", 1) + ":"
    for body in bodies:
        assert body["marker"] == marker, (
            f"a forwarded message carries marker {body['marker']!r}, expected {marker!r}"
        )
        assert body["execution"].startswith(express_prefix), (
            "a forwarded execution id is not an Express execution of the target state machine: "
            f"{body['execution']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
