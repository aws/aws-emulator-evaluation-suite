"""fifo-target-without-content-dedup-refuses-send-into-dead-letter-queue."""
from __future__ import annotations

import datetime as dt
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-target-without-content-dedup-refuses-send-into-dead-letter-queue"
GROUP = "dead-letter"
SERVICES = ["scheduler", "sqs"]

_TAG = {"sim2real": "scheduler-fifo-dedup-dlq"}
# Covers the first CreateSchedule waiting out role propagation (up to 55 s of retries) and the second.
_LEAD_S = 120
_RETRY = {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60}
_GROUP_ID = "orders"
_REFUSAL = (
    "The queue should either have ContentBasedDeduplication enabled or "
    "MessageDeduplicationId provided explicitly"
)
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    """``cap_s``, cut to what the runner leaves this check less a margin for its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10))


def _queue(ctx, sqs, name: str, attributes: dict) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=name, Attributes=attributes, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    return url, arn


def _role(ctx, iam, queue_arns: list[str]) -> str:
    """A role only EventBridge Scheduler in this account may assume, allowed to send to these queues."""
    name = ctx.unique_name("sim2real-xsvc-fifo-dlq-")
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
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    send = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arns}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps(send))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"), "NoSuchEntity")
    )
    return arn


def _schedule(ctx, sch, name: str, at: str, target: dict) -> str:
    """Create a one-time schedule, retrying only while IAM has not yet made the new role assumable."""
    for attempt in range(10):
        try:
            sch.create_schedule(
                Name=name,
                ScheduleExpression=f"at({at})",
                FlexibleTimeWindow={"Mode": "OFF"},
                Target=target,
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A role created moments ago is refused until IAM propagates it.
            if err["Code"] != "ValidationException" or "role" not in err.get("Message", "").lower():
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(
        _teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException")
    )
    return sch.get_schedule(Name=name)["Arn"]


def _receive(sqs, url: str) -> list[dict]:
    """Receive and delete whatever the queue holds now."""
    msgs = sqs.receive_message(
        QueueUrl=url,
        MaxNumberOfMessages=10,
        WaitTimeSeconds=1,
        AttributeNames=["All"],
        MessageAttributeNames=["All"],
    ).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return msgs


def _first(sqs, url: str, budget_s: float, what: str) -> dict:
    """The first message ``url`` receives within ``budget_s``."""
    start = time.monotonic()
    while True:
        msgs = _receive(sqs, url)
        if msgs:
            # Delivery is at least once: a redelivered copy carries the same message id.
            ids = {m["MessageId"] for m in msgs}
            assert len(ids) == 1, f"{what} received {len(ids)} distinct messages at once: {msgs!r}"
            return msgs[0]
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"{what} received nothing within {budget_s:.0f}s")
        time.sleep(1)


def _absent_for(observe, latency_s: float, floor_s: float = 10.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, 3 * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, 3 * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:negative-delivery",
    "cap:c4",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """A FIFO queue target without content-based deduplication refuses the scheduled send, so the
    invocation dead-letters with the queue's error and payload, while a twin FIFO target with
    content-based deduplication fired at the same instant receives the message.

    Reference: https://docs.aws.amazon.com/scheduler/latest/APIReference/API_SqsParameters.html
    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/configuring-schedule-dlq.html
    """
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    plain_url, plain_arn = _queue(
        ctx, sqs, ctx.unique_name("sim2real-xsvc-nodedup-") + ".fifo", {"FifoQueue": "true"}
    )
    dedup_url, dedup_arn = _queue(
        ctx,
        sqs,
        ctx.unique_name("sim2real-xsvc-dedup-") + ".fifo",
        {"FifoQueue": "true", "ContentBasedDeduplication": "true"},
    )
    dlq_url, dlq_arn = _queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-dlq-"), {})
    ctl_dlq_url, ctl_dlq_arn = _queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-ctldlq-"), {})
    role_arn = _role(ctx, iam, [plain_arn, dedup_arn, dlq_arn, ctl_dlq_arn])

    nominal = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=_LEAD_S)).replace(
        microsecond=0
    )
    at = nominal.strftime("%Y-%m-%dT%H:%M:%S")
    refused_input = json.dumps({"marker": ctx.unique_name("refused-")})
    control_input = json.dumps({"marker": ctx.unique_name("control-")})

    refused_name = ctx.unique_name("sim2real-xsvc-nodedup-")
    refused_arn = _schedule(ctx, sch, refused_name, at, {
        "Arn": plain_arn,
        "RoleArn": role_arn,
        "Input": refused_input,
        "SqsParameters": {"MessageGroupId": _GROUP_ID},
        "RetryPolicy": dict(_RETRY),
        "DeadLetterConfig": {"Arn": dlq_arn},
    })
    _schedule(ctx, sch, ctx.unique_name("sim2real-xsvc-dedup-"), at, {
        "Arn": dedup_arn,
        "RoleArn": role_arn,
        "Input": control_input,
        "SqsParameters": {"MessageGroupId": _GROUP_ID},
        "RetryPolicy": dict(_RETRY),
        "DeadLetterConfig": {"Arn": ctl_dlq_arn},
    })
    now = dt.datetime.now(dt.timezone.utc)
    assert now < nominal, f"setup ran past the scheduled instant {nominal.isoformat()}: {now!r}"

    wait_s = _budget_s(ctx, (nominal - now).total_seconds() + 180)
    delivered = _first(sqs, dedup_url, wait_s, "the deduplicating FIFO target")
    # The control's delay past the shared instant bounds how long a stray delivery could take.
    latency = max(0.0, (dt.datetime.now(dt.timezone.utc) - nominal).total_seconds())
    assert delivered["Body"] == control_input, (
        f"the deduplicating FIFO target received {delivered['Body']!r}, expected {control_input!r}"
    )
    assert delivered["Attributes"].get("MessageGroupId") == _GROUP_ID, (
        f"MessageGroupId is {delivered['Attributes'].get('MessageGroupId')!r}, expected {_GROUP_ID!r}"
    )

    dead = _first(sqs, dlq_url, _budget_s(ctx, 180), "the refused schedule's dead-letter queue")
    attrs = {k: v.get("StringValue") for k, v in dead.get("MessageAttributes", {}).items()}
    assert attrs.get("ERROR_CODE") == "InvalidParameterValue", (
        f"ERROR_CODE is {attrs.get('ERROR_CODE')!r}; attributes {attrs!r}"
    )
    assert attrs.get("ERROR_MESSAGE") == _REFUSAL, (
        f"ERROR_MESSAGE is {attrs.get('ERROR_MESSAGE')!r}, expected {_REFUSAL!r}"
    )
    assert attrs.get("TARGET_ARN") == plain_arn, (
        f"TARGET_ARN is {attrs.get('TARGET_ARN')!r}, expected the refusing queue's ARN"
    )
    assert attrs.get("SCHEDULE_ARN") == refused_arn, (
        f"SCHEDULE_ARN is {attrs.get('SCHEDULE_ARN')!r}, expected the refused schedule's ARN"
    )
    assert attrs.get("RETRY_ATTEMPTS") == "0", (
        f"RETRY_ATTEMPTS is {attrs.get('RETRY_ATTEMPTS')!r}, expected '0' under MaximumRetryAttempts=0"
    )
    body = json.loads(dead["Body"])
    assert body == {"MessageBody": refused_input, "QueueUrl": plain_url, "MessageGroupId": _GROUP_ID}, (
        f"dead-letter event body is {body!r}"
    )

    stray = _absent_for(lambda: _receive(sqs, plain_url) + _receive(sqs, ctl_dlq_url), latency)
    assert stray == [], f"{len(stray)} message(s) reached the refusing queue or the control DLQ: {stray!r}"
    depth = sqs.get_queue_attributes(
        QueueUrl=plain_url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    assert depth == {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}, (
        f"the refusing FIFO queue holds messages: {depth!r}"
    )
    # A redelivered copy of the dead-letter message carries its message id; another id is a second one.
    again = {m["MessageId"] for m in _receive(sqs, dlq_url)} - {dead["MessageId"]}
    assert not again, f"the refused schedule dead-lettered more than once: {sorted(again)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
