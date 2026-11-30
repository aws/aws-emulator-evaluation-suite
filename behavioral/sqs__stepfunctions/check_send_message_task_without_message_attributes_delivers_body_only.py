"""send-message-task-without-message-attributes-delivers-body-only."""
from __future__ import annotations

import hashlib
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-task-without-message-attributes-delivers-body-only"
GROUP = "sqs-integration"
SERVICES = ["sqs", "stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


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
    deadline = time.monotonic() + 180
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after 180s: {desc['status']!r}")
        time.sleep(2)


def _drain(sqs, url: str, want: int) -> dict:
    """Receive until ``want`` distinct bodies arrived; returns them keyed by body."""
    seen: dict = {}
    deadline = time.monotonic() + 90
    while len(seen) < want:
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
            MessageAttributeNames=["All"], AttributeNames=["All"],
        ).get("Messages", [])
        for m in batch:
            seen[m["Body"]] = m
        if len(seen) < want and time.monotonic() > deadline:
            raise AssertionError(f"only {len(seen)} of {want} messages arrived in 90s: {sorted(seen)!r}")
    return seen


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A sendMessage Task with no MessageAttributes delivers a message carrying none, while a
    sibling Task that sets one delivers exactly that attribute; both match the Task's MessageId.
    """
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    queue = ctx.unique_name("sim2real-sfnbare-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-sfnbare-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="send", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="send"),
                             "NoSuchEntity"))
    # fixed-wait: IAM exposes no signal that a new inline policy is effective; the retry still gates.
    time.sleep(10)

    definition = {
        "StartAt": "SendBare",
        "States": {
            "SendBare": {
                "Type": "Task", "Resource": "arn:aws:states:::sqs:sendMessage",
                "Parameters": {"QueueUrl": url, "MessageBody.$": "$.bare"},
                "ResultPath": "$.bareSent", "Next": "SendTagged",
            },
            "SendTagged": {
                "Type": "Task", "Resource": "arn:aws:states:::sqs:sendMessage",
                "Parameters": {
                    "QueueUrl": url, "MessageBody.$": "$.tagged",
                    "MessageAttributes": {"colour": {"DataType": "String", "StringValue": "teal"}},
                },
                "ResultPath": "$.taggedSent", "End": True,
            },
        },
    }
    machine = _machine(sfn, ctx.unique_name("sim2real-sfnbare-"), definition, role_arn)
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=machine),
                             "StateMachineDoesNotExist"))

    token = uuid.uuid4().hex
    bare, tagged = f"bare-{token}", f"tagged-{token}"
    execution = sfn.start_execution(stateMachineArn=machine,
                                    input=json.dumps({"bare": bare, "tagged": tagged}))
    desc = _finish(sfn, execution["executionArn"])
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    output = json.loads(desc["output"])
    bare_sent, tagged_sent = output["bareSent"], output["taggedSent"]

    bare_md5 = hashlib.md5(bare.encode()).hexdigest()
    assert bare_sent["MD5OfMessageBody"] == bare_md5, (
        f"bare Task reported body MD5 {bare_sent['MD5OfMessageBody']!r}, expected {bare_md5!r}"
    )
    assert "MD5OfMessageAttributes" not in bare_sent, (
        f"a send with no MessageAttributes reported an attribute digest: {sorted(bare_sent)!r}"
    )
    assert "MD5OfMessageAttributes" in tagged_sent, (
        f"a send with MessageAttributes reported no attribute digest: {sorted(tagged_sent)!r}"
    )

    got = _drain(sqs, url, 2)
    assert set(got) == {bare, tagged}, f"queue delivered bodies {sorted(got)!r}"
    assert got[bare]["MessageId"] == bare_sent["MessageId"], (
        "the bare message's MessageId differs from the one its Task returned"
    )
    assert got[tagged]["MessageId"] == tagged_sent["MessageId"], (
        "the tagged message's MessageId differs from the one its Task returned"
    )
    assert "MessageAttributes" not in got[bare], (
        f"the bare message arrived with attributes {got[bare].get('MessageAttributes')!r}"
    )
    attrs = got[tagged].get("MessageAttributes")
    assert attrs == {"colour": {"StringValue": "teal", "DataType": "String"}}, (
        f"the tagged message arrived with attributes {attrs!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
