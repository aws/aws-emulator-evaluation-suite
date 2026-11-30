"""send-message-task-to-a-fifo-queue-without-a-dedup-id-rejected-and-nothing-enqueued."""

from __future__ import annotations

import json
import os
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-task-to-a-fifo-queue-without-a-dedup-id-rejected-and-nothing-enqueued"
GROUP = "service-integration"
SERVICES = ["sqs", "stepfunctions"]

_NO_DEDUP = (
    "The queue should either have ContentBasedDeduplication enabled or "
    "MessageDeduplicationId provided explicitly"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _definition() -> str:
    """Send with the input's dedup id when it has one, and with no dedup id otherwise."""
    send = {"QueueUrl.$": "$.queue", "MessageBody.$": "$.body", "MessageGroupId": "jobs"}
    return json.dumps(
        {
            "StartAt": "Pick",
            "States": {
                "Pick": {
                    "Type": "Choice",
                    "Choices": [{"Variable": "$.dedup", "IsPresent": True, "Next": "WithId"}],
                    "Default": "WithoutId",
                },
                "WithId": {
                    "Type": "Task",
                    "Resource": "arn:aws:states:::sqs:sendMessage",
                    "Parameters": {**send, "MessageDeduplicationId.$": "$.dedup"},
                    "End": True,
                },
                "WithoutId": {
                    "Type": "Task",
                    "Resource": "arn:aws:states:::sqs:sendMessage",
                    "Parameters": send,
                    "End": True,
                },
            },
        }
    )


def _finish(sfn, sm_arn: str, payload: dict, budget_s: float = 60) -> dict:
    """Start one execution and poll DescribeExecution until it leaves RUNNING."""
    arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget_s}s")
        time.sleep(1)


def _received(sqs, url: str, through: str, budget_s: float = 60) -> list[tuple[str, str]]:
    """``(body, dedup id)`` of every message, in group order, until ``through`` arrives."""
    out: list[tuple[str, str]] = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        for m in sqs.receive_message(
            QueueUrl=url,
            MaxNumberOfMessages=10,
            WaitTimeSeconds=5,
            MessageSystemAttributeNames=["MessageDeduplicationId"],
        ).get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            out.append((m["Body"], m["Attributes"]["MessageDeduplicationId"]))
        if any(body == through for body, _ in out):
            return out
    raise AssertionError(f"{through!r} did not reach the queue in {budget_s}s; saw {out!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:eventing",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A Step Functions sendMessage task to a FIFO queue without content-based deduplication fails
    with SQS's refusal when it passes no deduplication ID, and enqueues nothing, while the same task
    with an ID succeeds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/connect-sqs.html
    """
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-sfndedup-") + ".fifo",
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "false"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]

    role = ctx.unique_name("sim2real-xsvc-sfndedup-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="send-to-own-queue",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}
                ],
            }
        ),
    )

    sm_name = ctx.unique_name("sim2real-xsvc-sfndedup-")[:80]
    sm_arn = None
    for attempt in range(8):
        try:
            sm_arn = sfn.create_state_machine(
                name=sm_name,
                definition=_definition(),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A newly created role is not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(
        _teardown(lambda: sfn.delete_state_machine(stateMachineArn=sm_arn), "StateMachineDoesNotExist")
    )

    n = os.urandom(4).hex()
    first_id = f"first-{n}"
    for attempt in range(8):
        ok = _finish(sfn, sm_arn, {"queue": url, "body": f"with-id-{n}", "dedup": first_id})
        # A new role or its policy may not be effective yet; the same dedup id makes a retry safe.
        if ok["status"] != "FAILED" or "is not authorized" not in ok.get("cause", ""):
            break
        if attempt < 7:
            time.sleep(2 ** min(attempt, 3))
    assert ok["status"] == "SUCCEEDED", (
        f"the task with a dedup id ended {ok['status']!r}: {ok.get('error')!r} "
        f"{ok.get('cause', '')[:300]!r}"
    )

    bad = _finish(sfn, sm_arn, {"queue": url, "body": f"without-id-{n}"})
    assert (bad["status"], bad.get("error")) == ("FAILED", "SQS.AmazonSQSException"), (
        f"the task without a dedup id ended {bad['status']!r} with error {bad.get('error')!r}"
    )
    sqs_message = bad.get("cause", "").split(" (Service:", 1)[0]
    assert sqs_message == _NO_DEDUP, f"the failed task cause was {bad.get('cause')!r}"
    carried = re.search(r"Error Code: ([^;)]+)", bad.get("cause", ""))
    assert carried and carried.group(1) == "InvalidParameterValue", (
        f"the failed task cause carried SQS error code {carried and carried.group(1)!r}"
    )

    after_id = f"after-{n}"
    tail = _finish(sfn, sm_arn, {"queue": url, "body": f"after-{n}", "dedup": after_id})
    assert tail["status"] == "SUCCEEDED", f"the follow-up task ended {tail['status']!r}"

    # One message group is delivered in send order, so a message the failed task had enqueued
    # would sit between the two that succeeded.
    got = _received(sqs, url, f"after-{n}")
    assert got == [(f"with-id-{n}", first_id), (f"after-{n}", after_id)], (
        f"the queue held {got!r}; the task without a dedup id may enqueue nothing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
