"""create-pipe-state-machine-target-batch-size-above-the-sqs-source-maximum-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-pipe-state-machine-target-batch-size-above-the-sqs-source-maximum-rejected"
GROUP = "validation"
SERVICES = ["pipes"]

_MARK = {"sim2real": CHECK}
_PASS_ONLY = json.dumps({"StartAt": "Done", "States": {"Done": {"Type": "Pass", "End": True}}})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Step Functions target sets no batch cap of its own: an SQS-source BatchSize of 10000 is
    accepted and kept, and only 10001, past the source maximum, is refused with a ValidationException.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-batching-concurrency.html
    """
    pipes = ctx.client("pipes")
    role_arn, role_name = _service_role(ctx)
    queue_arn = _queue_arn(ctx)
    machine_arn = _express_machine(ctx, role_arn)
    _grant_pipe_io(ctx, role_name, queue_arn, machine_arn)
    shared = {"RoleArn": role_arn, "Source": queue_arn, "Target": machine_arn,
              "DesiredState": "STOPPED", "Tags": dict(_MARK)}

    widest = ctx.unique_name("sim2real-sfcap-max-")
    _create_with_role_retry(ctx, Name=widest, SourceParameters=_window(10000), **shared)
    desc = _stable(ctx, widest)
    assert desc["CurrentState"] == "STOPPED", f"the BatchSize 10000 pipe settled in {desc['CurrentState']!r}"
    assert desc["SourceParameters"]["SqsQueueParameters"] == _window(10000)["SqsQueueParameters"], (
        f"the BatchSize 10000 pipe reads back {desc['SourceParameters']!r}"
    )
    assert desc["Target"] == machine_arn, "the accepted pipe does not read back its state machine target"

    past = ctx.unique_name("sim2real-sfcap-over-")
    ctx.on_cleanup(lambda n=past: _delete_pipe(ctx, n))
    answer = _refusal(lambda: pipes.create_pipe(Name=past, SourceParameters=_window(10001), **shared))
    assert answer == ("ValidationException", _range_message()), f"BatchSize 10001 was answered {answer!r}"
    missing = _refusal(lambda: pipes.describe_pipe(Name=past))
    assert missing == ("NotFoundException", f"Pipe {past} does not exist."), (
        f"the refused CreatePipe left a pipe: DescribePipe answered {missing!r}"
    )


def _window(size: int) -> dict:
    return {"SqsQueueParameters": {"BatchSize": size, "MaximumBatchingWindowInSeconds": 1}}


def _range_message() -> str:
    return "[numeric instance is greater than the required maximum (maximum: 10000, found: 10001)]"


def _refusal(call) -> tuple[str, str]:
    """(Error.Code, Error.Message) raised by ``call``; an unexpected success raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused but returned {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _service_role(ctx) -> tuple[str, str]:
    """One role the pipe and the state machine both assume."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfcap-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": ["pipes.amazonaws.com", "states.amazonaws.com"]}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _MARK.items()])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned Role.Arn {arn!r}, not the new role's ARN"
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn, name


def _grant_pipe_io(ctx, role_name: str, queue_arn: str, machine_arn: str) -> None:
    iam = ctx.client("iam")
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
         "Resource": queue_arn},
        {"Effect": "Allow", "Action": "states:StartSyncExecution", "Resource": machine_arn},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="pipe-io", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="pipe-io"),
                             "NoSuchEntity"))


def _queue_arn(ctx) -> str:
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-sfcap-q-")
    url = sqs.create_queue(QueueName=name, tags=dict(_MARK))["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"GetQueueAttributes returned QueueArn {arn!r}, not the new queue's ARN"
    )
    return arn


def _express_machine(ctx, role_arn: str) -> str:
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-sfcap-sm-")
    request = {"name": name, "definition": _PASS_ONLY, "roleArn": role_arn,
               "type": "EXPRESS", "tags": [{"key": k, "value": v} for k, v in _MARK.items()]}
    pause = 2.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(**request)["stateMachineArn"]
            break
        except ClientError as exc:
            # A fresh role is refused until Step Functions can assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    ctx.on_cleanup(lambda: _delete_machine(sfn, arn))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(name)}", arn
    ), f"CreateStateMachine returned stateMachineArn {arn!r}, not the new state machine's ARN"
    return arn


def _delete_machine(sfn, arn: str) -> None:
    """DeleteStateMachine, then wait until it no longer describes, so its role outlives it."""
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


def _create_with_role_retry(ctx, **request) -> None:
    """CreatePipe for the accepted leg, retried a bounded number of times while the role propagates."""
    pipes = ctx.client("pipes")
    name = request["Name"]
    ctx.on_cleanup(lambda: _delete_pipe(ctx, name))
    pause = 2.0
    for attempt in range(10):
        try:
            pipes.create_pipe(**request)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _stable(ctx, name: str) -> dict:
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


def _delete_pipe(ctx, name: str) -> None:
    """DeletePipe outside any transition, then poll DescribePipe to NotFound."""
    pipes = ctx.client("pipes")
    deadline = time.monotonic() + 150.0
    sent = False
    while time.monotonic() < deadline:
        try:
            state = pipes.describe_pipe(Name=name)["CurrentState"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if not sent and not state.endswith("ING"):
            try:
                pipes.delete_pipe(Name=name)
                sent = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("NotFoundException", "ConflictException"):
                    raise
        time.sleep(2)
    raise AssertionError(f"pipe {name} still existed 150 s after its teardown began")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
