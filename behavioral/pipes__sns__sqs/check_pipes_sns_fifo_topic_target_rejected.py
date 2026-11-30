"""pipes-sns-fifo-topic-target-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipes-sns-fifo-topic-target-rejected"
GROUP = "target-type"
SERVICES = ["pipes", "sns", "sqs"]

_SETTLED = {"RUNNING", "STOPPED", "CREATE_FAILED", "UPDATE_FAILED", "START_FAILED", "STOP_FAILED"}


def _quietly_gone(undo, *missing: str):
    """Teardown that treats the resource's own not-found codes as done and raises on the rest."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _expect_refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raises when ``fn`` succeeds instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


def _settle(pipes, name: str, budget_s: float = 240.0) -> str:
    """Poll DescribePipe until the pipe leaves its transitional states; raise on timeout."""
    deadline = time.monotonic() + budget_s
    seen = None
    while time.monotonic() < deadline:
        seen = pipes.describe_pipe(Name=name)["CurrentState"]
        if seen in _SETTLED:
            return seen
        time.sleep(5)
    raise AssertionError(f"pipe {name} was still {seen!r} after {budget_s} s")


def _drop_pipe(pipes, name: str) -> None:
    """Wait for a settled state, delete, then wait until DescribePipe reports it missing."""
    try:
        _settle(pipes, name)
        pipes.delete_pipe(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(5)
    raise AssertionError(f"pipe {name} still existed 180 s after DeletePipe")


def _queue(ctx, sqs, prefix: str) -> tuple[str, str]:
    url = sqs.create_queue(
        QueueName=ctx.unique_name(prefix)[:80], tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _quietly_gone(
            lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    return url, arn


def _topic(ctx, sns, name: str, attributes: dict) -> str:
    arn = sns.create_topic(
        Name=name, Attributes=attributes, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(_quietly_gone(lambda a=arn: sns.delete_topic(TopicArn=a), "NotFound"))
    return arn


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:eventing",
    "concern:data-plane",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """CreatePipe refuses an SNS FIFO topic as the target and leaves no pipe, while the same pipe
    aimed at a standard topic publishes the SQS record to that topic's subscribed queue.
    """
    sqs = ctx.client("sqs")
    sns = ctx.client("sns")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    feed_url, feed_arn = _queue(ctx, sqs, "sim2real-xsvc-feed-")
    idle_url, idle_arn = _queue(ctx, sqs, "sim2real-xsvc-idle-")
    sink_url, sink_arn = _queue(ctx, sqs, "sim2real-xsvc-sink-")

    plain_topic = _topic(ctx, sns, ctx.unique_name("sim2real-xsvc-plain-")[:200], {})
    fifo_topic = _topic(
        ctx, sns, ctx.unique_name("sim2real-xsvc-ord-")[:200] + ".fifo", {"FifoTopic": "true"}
    )

    sqs.set_queue_attributes(
        QueueUrl=sink_url,
        Attributes={
            "Policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "sns.amazonaws.com"},
                            "Action": "sqs:SendMessage",
                            "Resource": sink_arn,
                            "Condition": {"ArnEquals": {"aws:SourceArn": plain_topic}},
                        }
                    ],
                }
            )
        },
    )
    subscription = sns.subscribe(
        TopicArn=plain_topic,
        Protocol="sqs",
        Endpoint=sink_arn,
        Attributes={"RawMessageDelivery": "true"},
        ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(
        _quietly_gone(lambda: sns.unsubscribe(SubscriptionArn=subscription), "NotFound")
    )

    role_name = ctx.unique_name("sim2real-xsvc-snspipe-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "pipes.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quietly_gone(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="pipe-access",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "sqs:ReceiveMessage",
                            "sqs:DeleteMessage",
                            "sqs:GetQueueAttributes",
                        ],
                        "Resource": [feed_arn, idle_arn],
                    },
                    {
                        "Effect": "Allow",
                        "Action": "sns:Publish",
                        "Resource": [plain_topic, fifo_topic],
                    },
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _quietly_gone(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="pipe-access"),
            "NoSuchEntity",
        )
    )
    # fixed-wait: IAM exposes no signal for when a new role becomes assumable by the service.
    time.sleep(10)

    refused = ctx.unique_name("sim2real-xsvc-fifotgt-")[:64]
    ctx.on_cleanup(lambda: _drop_pipe(pipes, refused))
    code, message = _expect_refusal(
        lambda: pipes.create_pipe(
            Name=refused,
            RoleArn=role_arn,
            Source=idle_arn,
            Target=fifo_topic,
            DesiredState="STOPPED",
            Tags={"sim2real": CHECK},
        )
    )
    expected = json.dumps(
        {
            "ValidationErrorFields": [
                {"Name": "Target", "Message": "Invalid pipe target ARN"},
                {"Name": "Target", "Message": "SNS FIFO is not a supported service for a target."},
            ]
        },
        separators=(",", ":"),
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a FIFO topic target was answered {code!r}: {message!r}"
    )
    gone_code, gone_message = _expect_refusal(lambda: pipes.describe_pipe(Name=refused))
    assert (gone_code, gone_message) == ("NotFoundException", f"Pipe {refused} does not exist."), (
        f"the refused pipe read back as {gone_code!r}: {gone_message!r}"
    )

    control = ctx.unique_name("sim2real-xsvc-plaintgt-")[:64]
    pipes.create_pipe(
        Name=control,
        RoleArn=role_arn,
        Source=feed_arn,
        Target=plain_topic,
        SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _drop_pipe(pipes, control))
    state = _settle(pipes, control)
    assert state == "RUNNING", f"the standard-topic pipe settled in {state!r}, not RUNNING"

    payload = json.dumps({"shipment": ctx.unique_name("shp-")})
    sent = sqs.send_message(QueueUrl=feed_url, MessageBody=payload)["MessageId"]

    deadline = time.monotonic() + 180
    arrived: list = []
    while not arrived and time.monotonic() < deadline:
        arrived = sqs.receive_message(
            QueueUrl=sink_url, MaxNumberOfMessages=10, WaitTimeSeconds=10
        ).get("Messages", [])
    assert arrived, "nothing reached the standard topic's subscribed queue within 180 s"
    record = json.loads(arrived[0]["Body"])
    assert (record.get("messageId"), record.get("body"), record.get("eventSourceARN")) == (
        sent,
        payload,
        feed_arn,
    ), f"the published record did not carry the sent message: {record!r}"
    drained = {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}
    deadline = time.monotonic() + 90
    left: dict = {}
    while time.monotonic() < deadline:
        left = sqs.get_queue_attributes(QueueUrl=feed_url, AttributeNames=sorted(drained))[
            "Attributes"
        ]
        if left == drained:
            break
        time.sleep(5)
    assert left == {
        "ApproximateNumberOfMessages": "0",
        "ApproximateNumberOfMessagesNotVisible": "0",
    }, f"the delivered message was not removed from the source queue: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
