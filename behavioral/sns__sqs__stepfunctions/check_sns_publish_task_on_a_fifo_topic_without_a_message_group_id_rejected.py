"""sns-publish-task-on-a-fifo-topic-without-a-message-group-id-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sns-publish-task-on-a-fifo-topic-without-a-message-group-id-rejected"
GROUP = "rejected"
SERVICES = ["sns", "sqs", "stepfunctions"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SEQUENCE = re.compile(r"[0-9]+")

_STATES_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

_REFUSED = (
    "SNS.InvalidParameterException",
    "Invalid parameter: The MessageGroupId parameter is required for FIFO topics "
    "(Service: AmazonSNS; Status Code: 400; Error Code: InvalidParameter; "
    "Request ID: <request-id>; Proxy: null)",
)


def _budget_s(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """A wait bounded by cap_s and by the runner's remaining time less reserve_s, at least 1 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - reserve_s))


def _gone(undo, *missing: str):
    """Cleanup calling ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _definition(topic_arn: str) -> str:
    """Publish with the execution's group when it carries one, without it otherwise;
    a refused publish is caught so the execution reports SNS's error as its output."""
    caught = [{"ErrorEquals": ["States.ALL"], "ResultPath": "$.failure", "Next": "Refused"}]
    base = {"TopicArn": topic_arn, "Message.$": "$.body", "MessageDeduplicationId.$": "$.dedup"}
    return json.dumps({
        "StartAt": "HasGroup",
        "States": {
            "HasGroup": {
                "Type": "Choice",
                "Choices": [{"Variable": "$.group", "IsPresent": True, "Next": "Grouped"}],
                "Default": "Ungrouped",
            },
            "Grouped": {
                "Type": "Task", "Resource": "arn:aws:states:::sns:publish",
                "Parameters": dict(base, **{"MessageGroupId.$": "$.group"}),
                "ResultPath": "$.published", "Catch": caught, "End": True,
            },
            "Ungrouped": {
                "Type": "Task", "Resource": "arn:aws:states:::sns:publish",
                "Parameters": base, "ResultPath": "$.published", "Catch": caught, "End": True,
            },
            "Refused": {"Type": "Pass", "End": True},
        },
    })


def _finish(ctx, sfn, execution_arn: str) -> dict:
    """Poll the execution until it leaves RUNNING, inside the check's remaining time."""
    deadline = time.monotonic() + _budget_s(ctx, 120.0, 30)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after its wait: {desc['status']!r}")
        time.sleep(1)


def _propagating(failure: dict) -> bool:
    """The new role cannot be assumed yet, or its inline grant is not effective yet."""
    cause = failure.get("Cause") or ""
    return failure.get("Error") == "SNS.AuthorizationErrorException" or (
        failure.get("Error") == "States.TaskFailed"
        and cause.startswith("The principal states.amazonaws.com is not authorized")
    )


def _execute(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """The output of one SUCCEEDED execution, re-run only while the role propagates."""
    for attempt in range(8):
        arn = sfn.start_execution(stateMachineArn=machine_arn,
                                  input=json.dumps(payload))["executionArn"]
        desc = _finish(ctx, sfn, arn)
        assert desc["status"] == "SUCCEEDED", (
            f"every path ends in a terminal success state; got {desc['status']!r} "
            f"with {desc.get('error')!r}"
        )
        out = json.loads(desc["output"])
        if not (_propagating(out.get("failure", {})) and attempt < 7):
            return out
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _create_machine(ctx, sfn, name: str, definition: str, role_arn: str) -> str:
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_gone(lambda: _delete_machine(sfn, arn, 40.0), "StateMachineDoesNotExist"))
    return arn


def _delete_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and wait until it is gone, so its role outlives the deletion."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine was still deleting after {budget_s:.0f} s")
        time.sleep(2)


def _bodies(sqs, queue_url: str) -> list[str]:
    """Notification bodies received in one short poll, each deleted once read."""
    got = []
    for msg in sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=1).get("Messages", []):
        got.append(json.loads(msg["Body"])["Message"])
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return got


def _arrival(sqs, queue_url: str, body: str, budget_s: float) -> float:
    """Seconds until ``body`` is received from the queue."""
    start = time.monotonic()
    while body not in _bodies(sqs, queue_url):
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"{body!r} was not delivered within {budget_s:.0f}s")
    return time.monotonic() - start


def _absent_for(sqs, queue_url: str, latency_s: float) -> list[str]:
    """Every body received within the longer of 10 s or three times the measured latency."""
    deadline = time.monotonic() + max(10.0, 3 * latency_s)
    seen: list[str] = []
    while time.monotonic() < deadline:
        seen.extend(_bodies(sqs, queue_url))
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """An sns:publish Task with no MessageGroupId on a FIFO topic fails with the exact SNS
    error its Catch receives, and nothing reaches the subscribed queue until a group is given.
    """
    iam = ctx.client("iam")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    topic = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-nogroup-") + ".fifo",
        Attributes={"FifoTopic": "true"}, Tags=tag,
    )["TopicArn"]
    ctx.on_cleanup(_gone(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-nogroup-") + ".fifo",
        Attributes={"FifoQueue": "true"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=queue_url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}],
    })})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_gone(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    role = ctx.unique_name("sim2real-xsvc-nogroup-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_STATES_TRUST),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="publish", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic}],
    }))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="publish"),
                         "NoSuchEntity"))
    machine = _create_machine(ctx, sfn, ctx.unique_name("sim2real-xsvc-nogroup-"),
                              _definition(topic), role_arn)
    group = ctx.unique_name("grp-")

    # Positive control: the grouped path publishes and the queue receives it.
    control_body = ctx.unique_name("control-")
    control = _execute(ctx, sfn, machine,
                       {"body": control_body, "group": group, "dedup": ctx.unique_name("d-")})
    assert "failure" not in control, f"the grouped publish should succeed, got {control!r}"
    published = control["published"]
    assert _UUID.fullmatch(str(published.get("MessageId"))), (
        f"the grouped publish should report a UUID MessageId, got {published!r}"
    )
    assert _SEQUENCE.fullmatch(str(published.get("SequenceNumber"))), (
        f"the grouped publish should report a numeric FIFO SequenceNumber, got {published!r}"
    )
    latency = _arrival(sqs, queue_url, control_body, _budget_s(ctx, 90.0, 60))

    refused_body = ctx.unique_name("ungrouped-")
    refused_dedup = ctx.unique_name("d-")
    refused = _execute(ctx, sfn, machine, {"body": refused_body, "dedup": refused_dedup})
    failure = refused.get("failure", {})
    got = (failure.get("Error"),
           re.sub(r"Request ID: [^;)]+", "Request ID: <request-id>", failure.get("Cause") or ""))
    assert got == _REFUSED, f"the ungrouped publish should be caught as {_REFUSED!r}, got {got!r}"
    assert "published" not in refused, f"a refused publish produced a result: {refused!r}"

    leaked = _absent_for(sqs, queue_url, latency)
    assert leaked == [], f"messages arrived after the refused publish: {leaked!r}"

    # Restore the one missing thing: the same body with a group is delivered.
    restored = _execute(ctx, sfn, machine,
                        {"body": refused_body, "group": group, "dedup": refused_dedup})
    assert "failure" not in restored, f"the grouped retry was refused: {restored!r}"
    _arrival(sqs, queue_url, refused_body, _budget_s(ctx, 90.0, 30))

    # The machine's deletion is asynchronous; it ends gone, and only then is its role removed.
    _delete_machine(sfn, machine, _budget_s(ctx, 300.0, 60))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
