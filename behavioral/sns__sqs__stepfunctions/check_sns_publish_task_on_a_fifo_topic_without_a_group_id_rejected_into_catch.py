"""sns-publish-task-on-a-fifo-topic-without-a-group-id-rejected-into-catch."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sns-publish-task-on-a-fifo-topic-without-a-group-id-rejected-into-catch"
GROUP = "task-error-propagation"
SERVICES = ["sns", "sqs", "stepfunctions"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_SFN_TAG = [{"key": "sim2real", "value": CHECK}]


def _gone(fn, *codes: str):
    """A cleanup that runs ``fn`` and treats only ``codes`` as already deleted."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _definition(topic: str) -> str:
    """Route on ``$.group``: publish with it when present, without it otherwise; both catch."""
    catch = [{"ErrorEquals": ["States.ALL"], "ResultPath": "$.failure", "Next": "Caught"}]
    task = {"Type": "Task", "Resource": "arn:aws:states:::sns:publish",
            "ResultPath": "$.published", "Catch": catch, "End": True}
    return json.dumps({"StartAt": "Route", "States": {
        "Route": {"Type": "Choice", "Default": "Ungrouped", "Choices": [
            {"Variable": "$.group", "IsPresent": True, "Next": "Grouped"}]},
        "Grouped": {**task, "Parameters": {
            "TopicArn": topic, "Message.$": "$.body", "MessageGroupId.$": "$.group"}},
        "Ungrouped": {**task, "Parameters": {"TopicArn": topic, "Message.$": "$.body"}},
        "Caught": {"Type": "Pass", "End": True}}})


def _execute(sfn, machine: str, payload: dict) -> dict:
    """Run one execution to a terminal status and return its parsed output."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + 120
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            assert desc["status"] == "SUCCEEDED", (
                f"the execution ended {desc['status']!r}; every failure must reach the Catch")
            return json.loads(desc["output"])
        assert time.monotonic() < deadline, "the execution was still RUNNING after 120 s"
        time.sleep(1)


def _bodies(sqs, url: str, seconds: float) -> list[tuple[str, str]]:
    """(body, MessageGroupId) of every message received over ``seconds``, each deleted."""
    got: list[tuple[str, str]] = []
    end = time.monotonic() + seconds
    while True:
        wait = max(0, min(5, int(end - time.monotonic())))
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=wait,
                                     MessageSystemAttributeNames=["MessageGroupId"]
                                     ).get("Messages", []):
            got.append((m["Body"], m["Attributes"]["MessageGroupId"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if time.monotonic() >= end or got:
            return got


@tags("axis:rejection", "cap:c2", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An sns:publish Task on a FIFO topic without MessageGroupId fails with SNS's refusal, which
    a Catch receives, and nothing reaches the FIFO queue; the grouped twin is delivered.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-sfnfifo-") + ".fifo",
                             Attributes={"FifoTopic": "true",
                                         "ContentBasedDeduplication": "true"},
                             Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=topic))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-sfnfifo-") + ".fifo",
                           Attributes={"FifoQueue": "true"},
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}]})})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_gone(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    role_name = ctx.unique_name("sim2real-xsvc-sfnfifo-")
    role = iam.create_role(RoleName=role_name, Tags=_TAG, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="publish", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sns:Publish", "Resource": topic}]}))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="publish"),
                         "NoSuchEntity"))

    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-xsvc-sfnfifo-"), roleArn=role,
                definition=_definition(topic), tags=_SFN_TAG)["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions refuses a role it cannot assume yet; IAM exposes no readiness signal.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_gone(lambda: sfn.delete_state_machine(stateMachineArn=machine),
                         "StateMachineDoesNotExist"))

    group = ctx.unique_name("g-")
    for attempt in range(6):
        grouped_body = ctx.unique_name("grouped-")
        started = time.monotonic()
        out = _execute(sfn, machine, {"body": grouped_body, "group": group})
        failure = out.get("failure", {})
        # A new role is assumable, and its policy applies, only after IAM propagates them.
        propagating = failure.get("Error") == "SNS.AuthorizationErrorException" or str(
            failure.get("Cause", "")).startswith("The principal states.amazonaws.com is not")
        if not propagating or attempt == 5:
            break
        time.sleep(min(2 ** (attempt + 1), 15))
    assert "failure" not in out and "SequenceNumber" in out.get("published", {}), (
        f"the grouped publish must succeed with a FIFO SequenceNumber; output was {out!r}")
    first = _bodies(sqs, url, 60)
    latency = time.monotonic() - started
    assert first == [(grouped_body, group)], (
        f"the FIFO queue must receive the grouped body in its group; received {first!r}")

    ungrouped_body = ctx.unique_name("ungrouped-")
    out = _execute(sfn, machine, {"body": ungrouped_body})
    failure = out.get("failure", {})
    message = str(failure.get("Cause", "")).split(" (Service:", 1)[0]
    got = (failure.get("Error"), message, "published" in out)
    want = ("SNS.InvalidParameterException",
            "Invalid parameter: The MessageGroupId parameter is required for FIFO topics", False)
    assert got == want, f"the ungrouped Task's caught failure was {got!r}, expected {want!r}"

    # Hold for three times the grouped publish's delivery latency so a late delivery is caught.
    leaked = _bodies(sqs, url, max(10.0, 3 * latency))
    assert leaked == [], f"the refused publish still reached the queue: {leaked!r}"

    sfn.delete_state_machine(stateMachineArn=machine)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
