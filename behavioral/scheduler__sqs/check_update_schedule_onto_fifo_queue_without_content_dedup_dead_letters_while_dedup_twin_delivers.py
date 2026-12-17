"""update-schedule-onto-fifo-queue-without-content-dedup-dead-letters-while-dedup-twin-delivers."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-onto-fifo-queue-without-content-dedup-dead-letters-while-dedup-twin-delivers"
GROUP = "fifo-target"
SERVICES = ["scheduler", "sqs"]

_LABEL = {"Key": "sim2real", "Value": CHECK}
_PARKED = "at(2037-11-20T04:00:00)"
_NO_RETRY = {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60}
_DEDUP_REQUIRED = (
    "The queue should either have ContentBasedDeduplication enabled or "
    "MessageDeduplicationId provided explicitly"
)
_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found):
    """A cleanup for ``undo()`` that raises on every error except the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, name, attributes):
    """Create a queue, register its delete, and return ``(url, arn)``."""
    url = sqs.create_queue(QueueName=name, Attributes=attributes, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _role(ctx, iam, queue_arns):
    """A role for this account's schedules that may send to exactly these queues."""
    name = ctx.unique_name("sim2real-fifoupd-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_LABEL]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arns}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="send-queues", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send-queues"), "NoSuchEntity"))
    return arn


def _create_parked(ctx, sch, name, target):
    """Create a schedule parked far in the future; only the new role's propagation is retried."""
    pause = 2.0
    for attempt in range(10):
        try:
            sch.create_schedule(
                Name=name, ScheduleExpression=_PARKED, FlexibleTimeWindow={"Mode": "OFF"}, Target=target,
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err["Message"].lower() or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 10.0)
            continue
        ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))
        return


def _arrival(sqs, url, what, budget_s):
    """The first batch of messages ``url`` receives, with their attributes, within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10, MessageAttributeNames=["All"],
        ).get("Messages", [])
        if msgs:
            return msgs
        if time.monotonic() > deadline:
            raise AssertionError(f"nothing reached {what} within {budget_s:.0f}s")


# timing:real-time — schedule: 75 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:negative-delivery", "cap:c4", "concern:eventing", "concern:negative-classes",
    "concern:data-plane", "plane:data", "dp:api", "timing:real-time",
)
def run(ctx) -> None:
    """UpdateSchedule accepts a FIFO queue without content-based deduplication, but each send to it
    is refused into the dead-letter queue and nothing lands there, while a twin moved to a
    deduplicating FIFO queue delivers.

    Reference: https://docs.aws.amazon.com/scheduler/latest/APIReference/API_SqsParameters.html
    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/configuring-schedule-dlq.html
    """
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    base = ctx.unique_name("sim2real-fifoupd-")
    dedup_url, dedup_arn = _queue(
        ctx, sqs, f"{base}-dd.fifo", {"FifoQueue": "true", "ContentBasedDeduplication": "true"}
    )
    plain_url, plain_arn = _queue(ctx, sqs, f"{base}-nd.fifo", {"FifoQueue": "true"})
    dlq_url, dlq_arn = _queue(ctx, sqs, f"{base}-dlq", {})
    twin_dlq_url, twin_dlq_arn = _queue(ctx, sqs, f"{base}-tdlq", {})
    role_arn = _role(ctx, iam, [dedup_arn, plain_arn, dlq_arn, twin_dlq_arn])

    moved, twin = f"{base}-moved", f"{base}-twin"
    start = {"Arn": dedup_arn, "RoleArn": role_arn, "SqsParameters": {"MessageGroupId": "g1"}}
    _create_parked(ctx, sch, moved, start)
    _create_parked(ctx, sch, twin, start)

    when = datetime.now(timezone.utc) + timedelta(seconds=75)
    fire = f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})"
    moved_body, twin_body = f"moved-{base}", f"twin-{base}"
    sch.update_schedule(
        Name=moved, ScheduleExpression=fire, FlexibleTimeWindow={"Mode": "OFF"},
        Target={
            "Arn": plain_arn, "RoleArn": role_arn, "Input": moved_body,
            "SqsParameters": {"MessageGroupId": "g1"}, "RetryPolicy": _NO_RETRY,
            "DeadLetterConfig": {"Arn": dlq_arn},
        },
    )
    sch.update_schedule(
        Name=twin, ScheduleExpression=fire, FlexibleTimeWindow={"Mode": "OFF"},
        Target={
            "Arn": dedup_arn, "RoleArn": role_arn, "Input": twin_body,
            "SqsParameters": {"MessageGroupId": "g1"}, "RetryPolicy": _NO_RETRY,
            "DeadLetterConfig": {"Arn": twin_dlq_arn},
        },
    )
    moved_read = sch.get_schedule(Name=moved)
    assert moved_read["Target"]["Arn"] == plain_arn, (
        "UpdateSchedule did not keep the FIFO queue without content-based deduplication as the target"
    )

    budget = min(300.0, (ctx.time_left() or 600.0) - 120.0)
    delivered = _arrival(sqs, dedup_url, "the deduplicating FIFO queue", budget)
    assert [m["Body"] for m in delivered] == [twin_body], (
        f"the twin's queue received {[m['Body'] for m in delivered]!r}, expected [{twin_body!r}]"
    )

    dead = _arrival(sqs, dlq_url, "the moved schedule's dead-letter queue", budget)
    assert len(dead) == 1, f"the dead-letter queue received {len(dead)} messages: {dead!r}"
    attrs = {k: v.get("StringValue") for k, v in dead[0].get("MessageAttributes", {}).items()}
    assert attrs.get("ERROR_CODE") == "InvalidParameterValue", f"dead-letter attributes are {attrs!r}"
    assert attrs.get("ERROR_MESSAGE") == _DEDUP_REQUIRED, f"dead-letter ERROR_MESSAGE is {attrs.get('ERROR_MESSAGE')!r}"
    assert attrs.get("SCHEDULE_ARN") == moved_read["Arn"], (
        "the dead letter does not name the moved schedule's ARN"
    )

    # The dead letter is the terminal outcome of the only attempt (no retries), so the queue
    # without deduplication can hold nothing from it.
    leaked = sqs.receive_message(QueueUrl=plain_url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get("Messages", [])
    assert leaked == [], f"the queue without deduplication received {[m['Body'] for m in leaked]!r}"
    depth = sqs.get_queue_attributes(
        QueueUrl=plain_url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    assert depth == {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}, (
        f"the queue without deduplication reports depth {depth!r}"
    )
    twin_dead = sqs.receive_message(QueueUrl=twin_dlq_url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get("Messages", [])
    assert twin_dead == [], f"the delivering twin also dead-lettered {[m['Body'] for m in twin_dead]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
