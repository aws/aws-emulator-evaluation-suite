"""send-message-task-missing-message-body-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-task-missing-message-body-rejected"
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


def _single_send(url: str, params: dict) -> dict:
    """One sendMessage Task addressed to ``url`` with extra ``params``."""
    return {
        "StartAt": "Send",
        "States": {"Send": {
            "Type": "Task", "Resource": "arn:aws:states:::sqs:sendMessage",
            "Parameters": {"QueueUrl": url, **params}, "End": True,
        }},
    }


def _create(sfn, name: str, definition: dict, role_arn: str):
    """``create_state_machine``, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _refusal(ctx, sfn, fn) -> tuple:
    """``(code, message)`` of the refused call; an acceptance is torn down, then raises."""
    try:
        made = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    arn = made["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    raise AssertionError("a sendMessage Task with no MessageBody was accepted at create")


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


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateStateMachine refuses a sendMessage Task whose Parameters lack MessageBody, naming the
    field, and creates nothing; the same Task with MessageBody and no MessageAttributes delivers.
    """
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    queue = ctx.unique_name("sim2real-sfnnobody-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-sfnnobody-")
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

    control_name = ctx.unique_name("sim2real-sfnnobody-ok-")
    control = _create(sfn, control_name, _single_send(url, {"MessageBody.$": "$.text"}),
                      role_arn)["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=control),
                             "StateMachineDoesNotExist"))

    refused_name = ctx.unique_name("sim2real-sfnnobody-bad-")
    got = _refusal(ctx, sfn, lambda: _create(sfn, refused_name, _single_send(url, {}), role_arn))
    want = (
        "InvalidDefinition",
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: The field 'MessageBody' "
        "is required but was missing at /States/Send/Parameters'",
    )
    assert got == want, f"a Task without MessageBody: expected {want!r}, got {got!r}"

    refused_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{refused_name}"
    try:
        sfn.describe_state_machine(stateMachineArn=refused_arn)
        raise AssertionError("the refused state machine exists after its create was refused")
    except ClientError as exc:
        absent = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert absent == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{refused_arn}'"), (
        f"reading the refused state machine gave {absent!r}"
    )

    text = f"control-{uuid.uuid4().hex}"
    run_arn = sfn.start_execution(stateMachineArn=control,
                                  input=json.dumps({"text": text}))["executionArn"]
    desc = _finish(sfn, run_arn)
    assert desc["status"] == "SUCCEEDED", (
        f"control execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    sent_id = json.loads(desc["output"])["MessageId"]

    deadline = time.monotonic() + 90
    bodies: dict = {}
    while text not in bodies:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                                     MessageAttributeNames=["All"]).get("Messages", []):
            bodies[m["Body"]] = m
        if text not in bodies and time.monotonic() > deadline:
            raise AssertionError(f"control message not received in 90s; saw {sorted(bodies)!r}")
    assert list(bodies) == [text], f"queue held bodies {sorted(bodies)!r}, expected only the control"
    assert bodies[text]["MessageId"] == sent_id, "received MessageId differs from the Task's output"
    assert "MessageAttributes" not in bodies[text], (
        f"control message carried attributes {bodies[text].get('MessageAttributes')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
