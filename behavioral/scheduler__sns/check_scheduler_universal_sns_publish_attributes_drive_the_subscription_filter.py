"""scheduler-universal-sns-publish-attributes-drive-the-subscription-filter."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scheduler-universal-sns-publish-attributes-drive-the-subscription-filter"
GROUP = "event-propagation"
SERVICES = ["scheduler", "sns"]

_TAG = [{"Key": "sim2real", "Value": "scheduler-sns-universal-filter"}]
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


def _wire_inbox(
    ctx, sns, sqs, topic_arn: str, url: str, arn: str, *, subscribe: bool = True
) -> None:
    """Let the topic send to the queue and, unless told not to, subscribe it with raw delivery."""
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
    if not subscribe:
        return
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


def _subscribe_filtered(ctx, sns, topic_arn: str, queue_arn: str, routes: list[str]) -> None:
    sub = sns.subscribe(
        TopicArn=topic_arn,
        Protocol="sqs",
        Endpoint=queue_arn,
        Attributes={
            "RawMessageDelivery": "true",
            "FilterPolicy": json.dumps({"route": routes}),
        },
        ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_gone_ok(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))


def _publisher(ctx, sch, stem: str, partition: str, role_arn: str, request: dict) -> str:
    return _schedule(
        ctx,
        sch,
        stem,
        {
            "Arn": f"arn:{partition}:scheduler:::aws-sdk:sns:publish",
            "RoleArn": role_arn,
            "Input": json.dumps(request),
            "RetryPolicy": {"MaximumRetryAttempts": 0},
        },
    )


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:negative-delivery",
    "cap:c4",
    "cap:c7",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """MessageAttributes a universal sns:publish schedule sends reach raw SQS subscribers intact,
    and a subscription filter policy on them withholds the non-matching schedule's messages that
    an unfiltered subscriber of the same topic receives.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-universal.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-sched-filt-"), Tags=_TAG)[
        "TopicArn"
    ]
    ctx.on_cleanup(_gone_ok(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    partition = topic_arn.split(":")[1]
    audit_url, audit_arn = _new_queue(ctx, sqs, "sim2real-xsvc-sched-filt-all-")
    kept_url, kept_arn = _new_queue(ctx, sqs, "sim2real-xsvc-sched-filt-kept-")
    _wire_inbox(ctx, sns, sqs, topic_arn, audit_url, audit_arn)
    _wire_inbox(ctx, sns, sqs, topic_arn, kept_url, kept_arn, subscribe=False)
    _subscribe_filtered(ctx, sns, topic_arn, kept_arn, ["keep"])

    _, role_arn = _execution_role(
        ctx,
        iam,
        "sim2real-xsvc-sched-filt-",
        [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}],
    )
    keep_marker = ctx.unique_name("keep-")
    drop_marker = ctx.unique_name("drop-")
    for marker, route, stem in (
        (keep_marker, "keep", "sim2real-xsvc-sched-filt-keep-"),
        (drop_marker, "drop", "sim2real-xsvc-sched-filt-drop-"),
    ):
        _publisher(
            ctx,
            sch,
            stem,
            partition,
            role_arn,
            {
                "TopicArn": topic_arn,
                "Message": marker,
                "MessageAttributes": {
                    "route": {"DataType": "String", "StringValue": route},
                    "batch": {"DataType": "Number", "StringValue": "7"},
                },
            },
        )

    audit: list[dict] = []
    kept: list[dict] = []
    deadline = _bounded(ctx, _WAIT_S)
    while not ({keep_marker, drop_marker} <= {m["Body"] for m in audit} and kept):
        audit += _take(sqs, audit_url)
        kept += _take(sqs, kept_url)
        if time.monotonic() > deadline:
            raise AssertionError(
                f"within {_WAIT_S:.0f}s the unfiltered subscriber saw bodies "
                f"{sorted({m['Body'] for m in audit})!r} and the filtered one {len(kept)} "
                f"message(s); both schedules must publish to grade the filter"
            )
    by_body = {m["Body"]: m for m in audit}
    for marker, route in ((keep_marker, "keep"), (drop_marker, "drop")):
        attrs = {
            k: (v["DataType"], v["StringValue"])
            for k, v in by_body[marker].get("MessageAttributes", {}).items()
        }
        assert attrs == {"route": ("String", route), "batch": ("Number", "7")}, (
            f"the {route} schedule's message reached the raw subscriber with attributes "
            f"{attrs!r}, expected route={route!r} (String) and batch='7' (Number)"
        )

    # The unfiltered subscriber already holds the drop schedule's message, so its absence on the
    # filtered queue is the filter's doing; keep reading until the kept side delivers once more.
    kept_target = len([m for m in kept if m["Body"] == keep_marker]) + 1
    deadline = _bounded(ctx, _WAIT_S)
    while len([m for m in kept if m["Body"] == keep_marker]) < kept_target:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the filtered subscriber stopped receiving the matching schedule's messages; "
                f"bodies {[m['Body'] for m in kept]!r}"
            )
        kept += _take(sqs, kept_url)
    leaked = [m["Body"] for m in kept if m["Body"] != keep_marker]
    assert leaked == [], (
        f"the subscription filtering route=['keep'] received {leaked!r}, including the "
        f"route=drop schedule's message"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
