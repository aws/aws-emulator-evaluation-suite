"""sdk-receive-and-delete-tasks-consume-message-sent-before-start."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-receive-and-delete-tasks-consume-message-sent-before-start"
GROUP = "sqs-integration"
SERVICES = ["sqs", "stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_ROUNDS = 6


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _consumer(url: str) -> dict:
    """Long-poll the queue for up to ``_ROUNDS`` rounds; delete and report the first message."""
    return {
        "StartAt": "Init",
        "States": {
            "Init": {"Type": "Pass", "Result": {"round": 0}, "ResultPath": "$.loop",
                     "Next": "Receive"},
            "Receive": {
                "Type": "Task", "Resource": "arn:aws:states:::aws-sdk:sqs:receiveMessage",
                "Parameters": {"QueueUrl": url, "MaxNumberOfMessages": 1, "WaitTimeSeconds": 10},
                "ResultPath": "$.recv", "Next": "Got",
            },
            "Got": {
                "Type": "Choice",
                "Choices": [{"Variable": "$.recv.Messages[0]", "IsPresent": True,
                             "Next": "Delete"}],
                "Default": "Bump",
            },
            "Bump": {"Type": "Pass",
                     "Parameters": {"round.$": "States.MathAdd($.loop.round, 1)"},
                     "ResultPath": "$.loop", "Next": "Again"},
            "Again": {
                "Type": "Choice",
                "Choices": [{"Variable": "$.loop.round", "NumericLessThan": _ROUNDS,
                             "Next": "Receive"}],
                "Default": "Empty",
            },
            "Empty": {"Type": "Pass", "Result": {"found": False}, "End": True},
            "Delete": {
                "Type": "Task", "Resource": "arn:aws:states:::aws-sdk:sqs:deleteMessage",
                "Parameters": {"QueueUrl": url,
                               "ReceiptHandle.$": "$.recv.Messages[0].ReceiptHandle"},
                "ResultPath": None, "Next": "Report",
            },
            "Report": {"Type": "Pass", "Parameters": {
                "found": True,
                "messageId.$": "$.recv.Messages[0].MessageId",
                "body.$": "$.recv.Messages[0].Body",
            }, "End": True},
        },
    }


def _machine(sfn, name: str, definition: dict, role_arn: str) -> str:
    """Create the state machine, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _finish(sfn, execution_arn: str) -> dict:
    """Poll the execution until it leaves RUNNING."""
    deadline = time.monotonic() + 240
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after 240s: {desc['status']!r}")
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A state machine long-polling with SDK receiveMessage gets a message sent before it started,
    and its deleteMessage Task removes it: the queue stays empty past the visibility timeout.
    """
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    queue = ctx.unique_name("sim2real-sfnrecv-")
    url = sqs.create_queue(QueueName=queue, Attributes={"VisibilityTimeout": "5"},
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-sfnrecv-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="consume", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage"],
                       "Resource": queue_arn}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="consume"),
                             "NoSuchEntity"))
    # fixed-wait: IAM exposes no signal that a new inline policy is effective; the retry still gates.
    time.sleep(10)

    machine = _machine(sfn, ctx.unique_name("sim2real-sfnrecv-"), _consumer(url), role_arn)
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=machine),
                             "StateMachineDoesNotExist"))

    body = json.dumps({"order": uuid.uuid4().hex, "qty": 3})
    sent = sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"]

    desc = _finish(sfn, sfn.start_execution(stateMachineArn=machine, input="{}")["executionArn"])
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    assert out.get("found") is True, (
        f"the state machine polled {_ROUNDS} rounds of 10s and received nothing: {out!r}"
    )
    assert out["messageId"] == sent, "the received MessageId differs from the one SendMessage returned"
    assert out["body"] == body, f"the received body {out['body']!r} differs from {body!r}"

    # An undeleted message would return once its 5s visibility timeout lapses.
    late = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=15,
                               VisibilityTimeout=0).get("Messages", [])
    assert late == [], f"{len(late)} message(s) came back after the deleteMessage Task: {late!r}"

    deadline = time.monotonic() + 90
    while True:
        attrs = sqs.get_queue_attributes(
            QueueUrl=url,
            AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
        )["Attributes"]
        counts = (attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"])
        if counts == ("0", "0"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"queue counts never reached zero after the delete: {counts!r}")
        time.sleep(5)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
