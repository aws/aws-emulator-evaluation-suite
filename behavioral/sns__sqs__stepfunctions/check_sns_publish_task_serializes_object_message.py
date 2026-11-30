"""sns-publish-task-serializes-object-message."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sns-publish-task-serializes-object-message"
GROUP = "service_integration"
SERVICES = ['sns', 'sqs', 'stepfunctions']

_SFN_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, statements=None):
    """An execution role for this check's state machine, with an optional inline policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-sfn-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_SFN_TRUST)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="task", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="task"), "NoSuchEntity"))
    return arn


def _machine(ctx, definition, *, sm_type="EXPRESS", statements=None):
    """Create a state machine; a fresh role takes a few seconds before it may be assumed."""
    sfn = ctx.client("stepfunctions")
    role_arn = _role(ctx, statements)
    deadline = time.monotonic() + 90.0
    while True:
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-behav-sm-"), definition=json.dumps(definition),
                roleArn=role_arn, type=sm_type,
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or time.monotonic() > deadline:
                raise
            time.sleep(5)
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    return arn


def _sync(ctx, sm_arn, payload=None):
    """Run an EXPRESS machine synchronously and return the StartSyncExecution response."""
    sfn = ctx.client("stepfunctions")
    return sfn.start_sync_execution(stateMachineArn=sm_arn, input=json.dumps(payload or {}))


_ROLE_PROPAGATION_MARKER = "not authorized to assume the provided role"


def _sync_past_role_propagation(ctx, sm_arn, payload=None, *, propagation_s=120.0):
    """Run fresh sync executions until one does not fail on the just-created role's propagation
    into the first task that actually assumes it."""
    deadline = time.monotonic() + propagation_s
    while True:
        resp = _sync(ctx, sm_arn, payload)
        cause = resp.get("cause") or ""
        if resp["status"] != "FAILED" or _ROLE_PROPAGATION_MARKER not in cause:
            return resp
        if time.monotonic() >= deadline:
            return resp
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data", "concern:e2e")
def run(ctx) -> None:
    """An sns:publish task whose Message is a JSON object publishes it as JSON text that a
    raw-delivery SQS subscriber receives verbatim, field values resolved from the input.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/connect-sns.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-behav-topic-"))["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-q-"))["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"}, "Action": "sqs:SendMessage",
            "Resource": queue_arn, "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]})})
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            Attributes={"RawMessageDelivery": "true"},
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    definition = {"StartAt": "Publish", "States": {"Publish": {
        "Type": "Task", "Resource": "arn:aws:states:::sns:publish",
        "Parameters": {"TopicArn": topic_arn, "Message": {"field1": "somedata", "field2.$": "$.v"}},
        "End": True}}}
    sm_arn = _machine(ctx, definition, statements=[
        {"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}])
    resp = _sync_past_role_propagation(ctx, sm_arn, {"v": "from-input"})
    assert resp["status"] == "SUCCEEDED", (
        f"publishing an object Message must succeed, got {resp['status']!r} "
        f"error={resp.get('error')!r} cause={resp.get('cause')!r}"
    )
    assert isinstance(json.loads(resp["output"]).get("MessageId"), str), (
        f"the task output must carry the MessageId, got {resp['output']!r}"
    )
    body = None
    deadline = time.monotonic() + 60
    while body is None and time.monotonic() < deadline:
        for msg in sqs.receive_message(QueueUrl=queue_url, WaitTimeSeconds=5).get("Messages", []):
            body = msg["Body"]
    assert body is not None, "the subscriber queue received nothing within 60s"
    assert json.loads(body) == {"field1": "somedata", "field2": "from-input"}, (
        f"the delivered message must be the object serialized as JSON text, got {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
