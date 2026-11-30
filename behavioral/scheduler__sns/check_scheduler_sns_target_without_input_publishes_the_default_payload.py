"""scheduler-sns-target-without-input-publishes-the-default-payload."""
from __future__ import annotations

import datetime
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scheduler-sns-target-without-input-publishes-the-default-payload"
GROUP = "event-propagation"
SERVICES = ["scheduler", "sns"]

_TAG = [{"Key": "sim2real", "Value": "scheduler-sns-no-input"}]
_EVERY_MINUTE = "rate(1 minute)"
_WAIT_S = 240.0


def _bounded(ctx, seconds: float) -> float:
    """A monotonic deadline ``seconds`` ahead, never past the time the run has left."""
    left = ctx.time_left()
    if left is not None:
        seconds = max(1.0, min(seconds, left - 10.0))
    return time.monotonic() + seconds


def _gone_ok(undo, *codes: str):
    """A cleanup that runs ``undo`` and tolerates only the resource's not-found ``codes``."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _new_queue(ctx, sqs, stem: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(stem), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _gone_ok(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    return url, arn


def _wire_inbox(ctx, sns, sqs, topic_arn: str, url: str, arn: str) -> None:
    """Let the topic send to the queue, then subscribe the queue with raw delivery."""
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "sns.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})
    sub = sns.subscribe(
        TopicArn=topic_arn,
        Protocol="sqs",
        Endpoint=arn,
        Attributes={"RawMessageDelivery": "true"},
        ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_gone_ok(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))


def _execution_role(ctx, iam, stem: str, statements: list[dict]) -> tuple[str, str]:
    name = ctx.unique_name(stem)[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "scheduler.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]

    def _drop() -> None:
        try:
            for pname in iam.list_role_policies(RoleName=name)["PolicyNames"]:
                iam.delete_role_policy(RoleName=name, PolicyName=pname)
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop)
    iam.put_role_policy(
        RoleName=name,
        PolicyName="target-access",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    return name, arn


def _schedule(ctx, sch, stem: str, target: dict) -> str:
    """Create an every-minute schedule, waiting out the role's IAM propagation; return its ARN."""
    name = ctx.unique_name(stem)[:64]
    deadline = _bounded(ctx, 120.0)
    for attempt in range(10):
        try:
            arn = sch.create_schedule(
                Name=name,
                ScheduleExpression=_EVERY_MINUTE,
                FlexibleTimeWindow={"Mode": "OFF"},
                State="ENABLED",
                Target=target,
            )["ScheduleArn"]
            break
        except ClientError as exc:
            # A just-created role is not assumable yet; CreateSchedule says so as a ValidationException.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            if time.monotonic() > deadline:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    ctx.on_cleanup(
        _gone_ok(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException")
    )
    return arn


def _take(sqs, url: str) -> list[dict]:
    got = sqs.receive_message(
        QueueUrl=url,
        MaxNumberOfMessages=10,
        WaitTimeSeconds=2,
        MessageAttributeNames=["All"],
    ).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """A templated SNS target given no Input still publishes on every occurrence: each time the
    subscriber receives a Scheduled Event from aws.scheduler naming the schedule, detail empty.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-templated.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-sched-noin-"), Tags=_TAG)[
        "TopicArn"
    ]
    ctx.on_cleanup(_gone_ok(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    inbox_url, inbox_arn = _new_queue(ctx, sqs, "sim2real-xsvc-sched-noin-inbox-")
    dlq_url, dlq_arn = _new_queue(ctx, sqs, "sim2real-xsvc-sched-noin-dlq-")
    _wire_inbox(ctx, sns, sqs, topic_arn, inbox_url, inbox_arn)
    _, role_arn = _execution_role(
        ctx,
        iam,
        "sim2real-xsvc-sched-noin-",
        [
            {"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn},
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": dlq_arn},
        ],
    )
    schedule_arn = _schedule(
        ctx,
        sch,
        "sim2real-xsvc-sched-noin-",
        {
            "Arn": topic_arn,
            "RoleArn": role_arn,
            "DeadLetterConfig": {"Arn": dlq_arn},
            "RetryPolicy": {"MaximumRetryAttempts": 0},
        },
    )
    stored = sch.get_schedule(Name=schedule_arn.rsplit("/", 1)[1])["Target"]
    assert "Input" not in stored, f"GetSchedule reports an Input {stored.get('Input')!r}"

    # Delivery is at least once: a redelivered occurrence carries the same event id.
    received: dict[str, dict] = {}
    failed: list[dict] = []
    deadline = _bounded(ctx, _WAIT_S)
    while len(received) < 2 and not failed:
        for message in _take(sqs, inbox_url):
            received.setdefault(json.loads(message["Body"])["id"], message)
        failed += _take(sqs, dlq_url)
        if time.monotonic() > deadline:
            raise AssertionError(
                f"within {_WAIT_S:.0f}s the schedule with no Input published {len(received)} "
                f"occurrence(s) with distinct event ids and dead-lettered {len(failed)}; "
                f"two published ones are expected"
            )
    assert not failed, (
        f"an occurrence was dead-lettered instead of published: "
        f"{[m.get('MessageAttributes') for m in failed]!r}"
    )
    events = []
    for message in list(received.values())[:2]:
        event = json.loads(message["Body"])
        shape = {k: event.get(k) for k in ("version", "detail-type", "source", "detail")}
        assert shape == {
            "version": "0",
            "detail-type": "Scheduled Event",
            "source": "aws.scheduler",
            "detail": "{}",
        }, f"the default payload has {shape!r}, expected a Scheduled Event with empty detail '{{}}'"
        assert event.get("resources") == [schedule_arn], (
            f"the default payload names resources {event.get('resources')!r}, expected only the "
            f"schedule that fired"
        )
        where = (event.get("account"), event.get("region"))
        assert where == (ctx.account, ctx.region), (
            f"the default payload names account/region of shape {[len(str(v)) for v in where]!r}, "
            f"expected the schedule's own account and region {ctx.region!r}"
        )
        assert str(uuid.UUID(event["id"])) == event["id"], f"event id {event['id']!r} is not a UUID"
        fired = datetime.datetime.strptime(event["time"], "%Y-%m-%dT%H:%M:%SZ")
        events.append((event["id"], fired.replace(tzinfo=datetime.timezone.utc)))
    (_, first_at), (_, second_at) = sorted(events, key=lambda e: e[1])
    assert second_at > first_at, (
        f"two occurrences of a rate(1 minute) schedule report the same time {first_at.isoformat()}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
