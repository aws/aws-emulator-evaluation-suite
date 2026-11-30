"""scheduler-sns-topic-policy-deny-withholds-a-permitted-schedule-role."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scheduler-sns-topic-policy-deny-withholds-a-permitted-schedule-role"
GROUP = "permission-chain"
SERVICES = ["scheduler", "sns"]

_TAG = [{"Key": "sim2real", "Value": "scheduler-sns-topic-deny"}]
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


def _topic_policy(topic_arn: str, account: str, denied_role_arn: str | None) -> str:
    """The owner may act on the topic; when given, ``denied_role_arn`` may not publish to it."""
    statements = [
        {
            "Sid": "OwnerAccess",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{topic_arn.split(':')[1]}:iam::{account}:root"},
            "Action": ["sns:Publish", "sns:Subscribe", "sns:GetTopicAttributes"],
            "Resource": topic_arn,
        }
    ]
    if denied_role_arn:
        statements.append(
            {
                "Sid": "NoPublishForOneRole",
                "Effect": "Deny",
                "Principal": {"AWS": denied_role_arn},
                "Action": "sns:Publish",
                "Resource": topic_arn,
            }
        )
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _set_policy(sns, topic_arn: str, policy: str, deadline: float) -> None:
    """SetTopicAttributes, retrying while a just-created role principal is not yet resolvable."""
    for attempt in range(10):
        try:
            sns.set_topic_attributes(TopicArn=topic_arn, AttributeName="Policy", AttributeValue=policy)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameter" or attempt == 9:
                raise
            if time.monotonic() > deadline:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:negative-delivery",
    "cap:c4",
    "cap:c7",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """An explicit Deny in the topic policy keeps a schedule role that holds sns:Publish from
    publishing: its occurrence is dead-lettered with AuthorizationError while a twin role delivers,
    and removing only the Deny lets the same schedule deliver.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-templated.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-sched-tdeny-"), Tags=_TAG)[
        "TopicArn"
    ]
    ctx.on_cleanup(_gone_ok(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    inbox_url, inbox_arn = _new_queue(ctx, sqs, "sim2real-xsvc-sched-tdeny-inbox-")
    dlq_url, dlq_arn = _new_queue(ctx, sqs, "sim2real-xsvc-sched-tdeny-dlq-")
    _wire_inbox(ctx, sns, sqs, topic_arn, inbox_url, inbox_arn)

    same_grant = [
        {"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn},
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": dlq_arn},
    ]
    _, twin_arn = _execution_role(ctx, iam, "sim2real-xsvc-sched-tdeny-twin-", same_grant)
    _, barred_arn = _execution_role(ctx, iam, "sim2real-xsvc-sched-tdeny-bar-", same_grant)
    _set_policy(
        sns, topic_arn, _topic_policy(topic_arn, ctx.account, barred_arn), _bounded(ctx, 120.0)
    )
    stored = json.loads(sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]["Policy"])
    denies = [s for s in stored["Statement"] if s.get("Effect") == "Deny"]
    assert len(denies) == 1, f"the topic policy read back holds Deny statements {denies!r}"

    twin_marker = ctx.unique_name("twin-")
    barred_marker = ctx.unique_name("barred-")
    _schedule(
        ctx,
        sch,
        "sim2real-xsvc-sched-tdeny-twin-",
        {
            "Arn": topic_arn,
            "RoleArn": twin_arn,
            "Input": twin_marker,
            "DeadLetterConfig": {"Arn": dlq_arn},
            "RetryPolicy": {"MaximumRetryAttempts": 0},
        },
    )
    barred_schedule = _schedule(
        ctx,
        sch,
        "sim2real-xsvc-sched-tdeny-bar-",
        {
            "Arn": topic_arn,
            "RoleArn": barred_arn,
            "Input": barred_marker,
            "DeadLetterConfig": {"Arn": dlq_arn},
            "RetryPolicy": {"MaximumRetryAttempts": 0},
        },
    )

    bodies: list[str] = []
    refusals: list[dict] = []
    deadline = _bounded(ctx, _WAIT_S)
    while not (twin_marker in bodies and refusals):
        bodies += [m["Body"] for m in _take(sqs, inbox_url)]
        refusals += [
            m
            for m in _take(sqs, dlq_url)
            if m.get("MessageAttributes", {}).get("SCHEDULE_ARN", {}).get("StringValue")
            == barred_schedule
        ]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"within {_WAIT_S:.0f}s the twin role delivered {bodies.count(twin_marker)} "
                f"message(s) and the barred schedule dead-lettered {len(refusals)} event(s); "
                f"both must happen to grade the topic policy's Deny"
            )
    code = refusals[0]["MessageAttributes"]["ERROR_CODE"]["StringValue"]
    assert code == "AuthorizationError", (
        f"the barred schedule was dead-lettered with ERROR_CODE {code!r}, expected "
        f"'AuthorizationError' from the topic policy's explicit Deny"
    )
    assert barred_marker not in bodies, (
        f"the barred role's payload reached the subscriber although the topic policy denies it "
        f"sns:Publish; bodies seen {bodies!r}"
    )

    sns.set_topic_attributes(
        TopicArn=topic_arn,
        AttributeName="Policy",
        AttributeValue=_topic_policy(topic_arn, ctx.account, None),
    )
    deadline = _bounded(ctx, _WAIT_S)
    while barred_marker not in bodies:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{_WAIT_S:.0f}s after removing only the Deny statement, the barred schedule's "
                f"payload {barred_marker!r} has still not arrived; bodies seen {bodies!r}"
            )
        bodies += [m["Body"] for m in _take(sqs, inbox_url)]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
