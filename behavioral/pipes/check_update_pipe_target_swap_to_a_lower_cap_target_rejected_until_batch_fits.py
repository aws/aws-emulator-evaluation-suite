"""update-pipe-target-swap-to-a-lower-cap-target-rejected-until-batch-fits."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-pipe-target-swap-to-a-lower-cap-target-rejected-until-batch-fits"
GROUP = "validation"
SERVICES = ["pipes"]

_OWN = {"sim2real": CHECK}
_NOOP_FLOW = json.dumps({"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The batch cap follows the target: UpdatePipe moving a BatchSize 100 pipe from a state machine to
    an SNS topic is a ValidationException that keeps the old target, and the same move at 10 is applied.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-batching-concurrency.html
    """
    pipes = ctx.client("pipes")
    role_arn, role_name = _role(ctx)
    queue = _queue(ctx)
    topic = _topic(ctx)
    machine = _machine(ctx, role_arn)
    _policy(ctx, role_name, queue, machine, topic)

    name = ctx.unique_name("sim2real-swap-")
    _create(ctx, Name=name, RoleArn=role_arn, Source=queue, Target=machine, DesiredState="STOPPED",
            SourceParameters={"SqsQueueParameters": _batch(100)}, Tags=dict(_OWN))
    before = _idle(ctx, name)
    assert (before["CurrentState"], before["Target"]) == ("STOPPED", machine), (
        f"the BatchSize 100 pipe settled as {before['CurrentState']!r}; target is the machine: "
        f"{before['Target'] == machine}"
    )
    assert before["SourceParameters"]["SqsQueueParameters"] == _batch(100), (
        f"the pipe reads back {before['SourceParameters']!r}"
    )

    moved = _refusal(lambda: pipes.update_pipe(Name=name, RoleArn=role_arn, Target=topic))
    field = {"Name": "BatchSize",
             "Message": "The configured batch size 100 is greater than the max supported batch size 10 for target sns."}
    assert moved == ("ValidationException", json.dumps({"ValidationErrorFields": [field]}, separators=(",", ":"))), (
        f"moving a BatchSize 100 pipe to an SNS target was answered {moved!r}"
    )
    kept = _idle(ctx, name)
    assert (kept["Target"], kept["SourceParameters"]["SqsQueueParameters"]) == (machine, _batch(100)), (
        f"the refused UpdatePipe changed the pipe: target is the machine: {kept['Target'] == machine}, "
        f"source parameters {kept['SourceParameters']!r}"
    )

    pipes.update_pipe(Name=name, RoleArn=role_arn, Target=topic, SourceParameters={"SqsQueueParameters": _batch(10)})
    after = _idle(ctx, name)
    assert (after["CurrentState"], after["Target"]) == ("STOPPED", topic), (
        f"the batch-10 move left the pipe {after['CurrentState']!r}; target is the topic: {after['Target'] == topic}"
    )
    assert after["SourceParameters"]["SqsQueueParameters"] == _batch(10), (
        f"the batch-10 move reads back {after['SourceParameters']!r}"
    )


def _batch(size: int) -> dict:
    return {"BatchSize": size, "MaximumBatchingWindowInSeconds": 1}


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; it is a failure for ``call`` to succeed."""
    try:
        value = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"a refusal was expected, but the call returned {value!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx) -> tuple[str, str]:
    """A role both the pipe and the state machine trust."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-swap-r-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": ["pipes.amazonaws.com", "states.amazonaws.com"]}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _OWN.items()])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned Role.Arn {arn!r}, not the new role's ARN"
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn, name


def _policy(ctx, role_name: str, queue: str, machine: str, topic: str) -> None:
    iam = ctx.client("iam")
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
         "Resource": queue},
        {"Effect": "Allow", "Action": "states:StartSyncExecution", "Resource": machine},
        {"Effect": "Allow", "Action": "sns:Publish", "Resource": topic},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="pipe-targets", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="pipe-targets"),
                             "NoSuchEntity"))


def _queue(ctx) -> str:
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-swap-q-")
    url = sqs.create_queue(QueueName=name, tags=dict(_OWN))["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"GetQueueAttributes returned QueueArn {arn!r}, not the new queue's ARN"
    )
    return arn


def _topic(ctx) -> str:
    sns = ctx.client("sns")
    name = ctx.unique_name("sim2real-swap-t-")
    arn = sns.create_topic(Name=name, Tags=[{"Key": k, "Value": v} for k, v in _OWN.items()])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"CreateTopic returned TopicArn {arn!r}, not the new topic's ARN"
    )
    return arn


def _machine(ctx, role_arn: str) -> str:
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-swap-sm-")
    request = {"name": name, "definition": _NOOP_FLOW, "roleArn": role_arn,
               "type": "EXPRESS", "tags": [{"key": k, "value": v} for k, v in _OWN.items()]}
    wait_s = 2.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(**request)["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions refuses a role it cannot assume yet (IAM propagation).
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(wait_s)
        wait_s = min(wait_s * 1.5, 8.0)
    ctx.on_cleanup(lambda: _remove_machine(sfn, arn))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(name)}", arn
    ), f"CreateStateMachine returned stateMachineArn {arn!r}, not the new state machine's ARN"
    return arn


def _remove_machine(sfn, arn: str) -> None:
    """DeleteStateMachine and wait until it stops describing, so the role it uses outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    # A deleted state machine reads DELETING for minutes before it stops describing.
    deadline = time.monotonic() + 360.0
    while time.monotonic() < deadline:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(5)  # poll-interval: deletion takes minutes; a 2 s poll would spend about 180 calls
    raise AssertionError("the state machine still described 360 s after DeleteStateMachine")


def _create(ctx, **request) -> None:
    """CreatePipe, retried a bounded number of times while the new role propagates."""
    pipes = ctx.client("pipes")
    name = request["Name"]
    ctx.on_cleanup(lambda: _gone(ctx, name))
    wait_s = 2.0
    for attempt in range(10):
        try:
            pipes.create_pipe(**request)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(wait_s)
        wait_s = min(wait_s * 1.5, 8.0)


def _idle(ctx, name: str) -> dict:
    """DescribePipe once no transition is in progress."""
    pipes = ctx.client("pipes")
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 60.0)))
    while True:
        desc = pipes.describe_pipe(Name=name)
        if not desc["CurrentState"].endswith("ING"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe still {desc['CurrentState']!r} when the wait ran out")
        time.sleep(2)


def _gone(ctx, name: str) -> None:
    """DeletePipe outside a transition, then poll DescribePipe until NotFound."""
    pipes = ctx.client("pipes")
    deadline = time.monotonic() + 150.0
    requested = False
    while time.monotonic() < deadline:
        try:
            state = pipes.describe_pipe(Name=name)["CurrentState"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if not requested and not state.endswith("ING"):
            try:
                pipes.delete_pipe(Name=name)
                requested = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("NotFoundException", "ConflictException"):
                    raise
        time.sleep(2)
    raise AssertionError(f"pipe {name} still existed 150 s after its teardown began")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
