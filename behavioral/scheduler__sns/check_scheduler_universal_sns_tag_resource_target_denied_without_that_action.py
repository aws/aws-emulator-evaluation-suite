"""scheduler-universal-sns-tag-resource-target-denied-without-that-action."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scheduler-universal-sns-tag-resource-target-denied-without-that-action"
GROUP = "permission-chain"
SERVICES = ["scheduler", "sns"]

_TAG = [{"Key": "sim2real", "Value": "scheduler-sns-universal-tag"}]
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


def _topic_tags(sns, topic_arn: str) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in sns.list_tags_for_resource(ResourceArn=topic_arn)["Tags"]}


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
    """A role allowed only sns:Publish delivers through a universal sns:publish target, yet its
    universal sns:tagResource schedule is dead-lettered and tags nothing until sns:TagResource is
    granted: the permission a schedule needs follows the API its target calls.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-universal.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-sched-utag-"), Tags=_TAG)[
        "TopicArn"
    ]
    ctx.on_cleanup(_gone_ok(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    partition = topic_arn.split(":")[1]
    inbox_url, inbox_arn = _new_queue(ctx, sqs, "sim2real-xsvc-sched-utag-inbox-")
    dlq_url, dlq_arn = _new_queue(ctx, sqs, "sim2real-xsvc-sched-utag-dlq-")
    _wire_inbox(ctx, sns, sqs, topic_arn, inbox_url, inbox_arn)

    role_name, role_arn = _execution_role(
        ctx,
        iam,
        "sim2real-xsvc-sched-utag-",
        [
            {"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn},
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": dlq_arn},
        ],
    )

    marker = ctx.unique_name("published-")
    tag_key = "scheduled-by"
    tag_value = ctx.unique_name("tagger-")
    _schedule(
        ctx,
        sch,
        "sim2real-xsvc-sched-utag-pub-",
        {
            "Arn": f"arn:{partition}:scheduler:::aws-sdk:sns:publish",
            "RoleArn": role_arn,
            "Input": json.dumps({"TopicArn": topic_arn, "Message": marker}),
            "DeadLetterConfig": {"Arn": dlq_arn},
            "RetryPolicy": {"MaximumRetryAttempts": 0},
        },
    )
    tagger_arn = _schedule(
        ctx,
        sch,
        "sim2real-xsvc-sched-utag-tag-",
        {
            "Arn": f"arn:{partition}:scheduler:::aws-sdk:sns:tagResource",
            "RoleArn": role_arn,
            "Input": json.dumps(
                {"ResourceArn": topic_arn, "Tags": [{"Key": tag_key, "Value": tag_value}]}
            ),
            "DeadLetterConfig": {"Arn": dlq_arn},
            "RetryPolicy": {"MaximumRetryAttempts": 0},
        },
    )

    # The publish arriving and the tagger's dead-letter event together bound the absence below.
    delivered: list[str] = []
    refusals: list[dict] = []
    deadline = _bounded(ctx, _WAIT_S)
    while not (delivered and refusals):
        delivered += [m["Body"] for m in _take(sqs, inbox_url)]
        refusals += [
            m
            for m in _take(sqs, dlq_url)
            if m.get("MessageAttributes", {}).get("SCHEDULE_ARN", {}).get("StringValue")
            == tagger_arn
        ]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"within {_WAIT_S:.0f}s the universal sns:publish schedule delivered "
                f"{len(delivered)} message(s) and the sns:tagResource schedule dead-lettered "
                f"{len(refusals)} event(s); both must happen to grade the denial"
            )
    assert marker in delivered, (
        f"the universal sns:publish schedule delivered bodies {delivered!r}, expected {marker!r}"
    )
    attrs = refusals[0]["MessageAttributes"]
    code = attrs["ERROR_CODE"]["StringValue"]
    assert code == "AuthorizationError", (
        f"the sns:tagResource schedule was dead-lettered with ERROR_CODE {code!r}, expected "
        f"'AuthorizationError' for a role that may only publish; attributes {sorted(attrs)!r}"
    )
    tags_now = _topic_tags(sns, topic_arn)
    assert tag_key not in tags_now, (
        f"the topic carries {tag_key}={tags_now[tag_key]!r} although the role was never allowed "
        f"sns:TagResource and its invocation was refused"
    )

    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="tagging-granted",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "sns:TagResource", "Resource": topic_arn}
                ],
            }
        ),
    )
    deadline = _bounded(ctx, _WAIT_S)
    while tags_now.get(tag_key) != tag_value:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{_WAIT_S:.0f}s after granting sns:TagResource and changing nothing else, the "
                f"topic tags are {tags_now!r}; expected {tag_key}={tag_value!r} from the schedule"
            )
        # poll-interval: the schedule fires once a minute, so faster reads only add calls
        time.sleep(5.0)
        tags_now = _topic_tags(sns, topic_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
