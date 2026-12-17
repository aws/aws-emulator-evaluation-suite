"""scheduled-message-over-target-queue-size-limit-refused-into-dead-letter-queue."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scheduled-message-over-target-queue-size-limit-refused-into-dead-letter-queue"
GROUP = "data-plane"
SERVICES = ["scheduler", "sqs"]

# The smallest MaximumMessageSize SQS accepts; the refused body is one byte past it.
_QUEUE_LIMIT = 1024
_LEAD_S = 30
_ARRIVAL_BUDGET_S = 420
_ROLE_READY_BUDGET_S = 180
_NOT_FOUND = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_ROLE_NOT_ASSUMABLE = (
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
)
_SQS_REFUSAL_CODE = "InvalidParameterValue"
_SQS_REFUSAL_MESSAGE = (
    f"One or more parameters are invalid. Reason: Message must be shorter than {_QUEUE_LIMIT} bytes."
)


# timing:real-time — schedule: 30 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:rejection",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "cap:c1",
    "cap:c4",
    "timing:real-time",
)
def run(ctx) -> None:
    """A one-time schedule whose input exceeds its target queue's MaximumMessageSize is refused by
    SQS and dead-lettered with SQS's code, message and the whole input, while a twin at exactly the
    limit fires at the same instant into the same queue and is delivered.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/configuring-schedule-dlq.html
    """
    sqs = ctx.client("sqs")
    sch = ctx.client("scheduler")

    small_url, small_arn = _queue(ctx, {"MaximumMessageSize": str(_QUEUE_LIMIT)})
    attrs = sqs.get_queue_attributes(QueueUrl=small_url, AttributeNames=["MaximumMessageSize"])
    assert attrs["Attributes"]["MaximumMessageSize"] == str(_QUEUE_LIMIT), (
        f"target queue size limit reads {attrs['Attributes']!r}, expected {_QUEUE_LIMIT}"
    )
    dlq_url, dlq_arn = _queue(ctx, {})
    role_arn = _execution_role(ctx, [small_arn, dlq_arn])

    fits_marker = ctx.unique_name("fits-")
    over_marker = ctx.unique_name("over-")
    fits_body = _body_of_size(fits_marker, _QUEUE_LIMIT)
    over_body = _body_of_size(over_marker, _QUEUE_LIMIT + 1)

    def target(body: str) -> dict:
        return {
            "Arn": small_arn,
            "RoleArn": role_arn,
            "Input": body,
            "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60},
            "DeadLetterConfig": {"Arn": dlq_arn},
        }

    # The first create proves the scheduler can assume the new role; the shared firing instant is
    # chosen only after that, so neither schedule is created against an instant already past.
    over_name = _schedule(ctx, _instant(3600), target(over_body), state="DISABLED")
    same_instant = _instant(_LEAD_S)
    _schedule(ctx, same_instant, target(fits_body))
    sch.update_schedule(
        Name=over_name,
        ScheduleExpression=same_instant,
        ScheduleExpressionTimezone="UTC",
        FlexibleTimeWindow={"Mode": "OFF"},
        ActionAfterCompletion="NONE",
        State="ENABLED",
        Target=target(over_body),
    )
    over = sch.get_schedule(Name=over_name)
    assert (over["State"], over["ScheduleExpression"]) == ("ENABLED", same_instant), (
        f"the over-limit schedule reads {(over['State'], over['ScheduleExpression'])!r}, "
        f"expected ('ENABLED', {same_instant!r})"
    )
    over_arn = over["Arn"]

    delivered = _next_message(ctx, small_url, "the at-limit schedule's message in its queue")
    assert delivered["Body"] == fits_body, (
        f"the target queue received a {len(delivered['Body'])}-byte body, expected the "
        f"{_QUEUE_LIMIT}-byte at-limit input marked {fits_marker!r}"
    )

    dead = _next_message(ctx, dlq_url, "the over-limit schedule's dead-letter event")
    event = json.loads(dead["Body"])
    assert event == {"MessageBody": over_body, "QueueUrl": small_url}, (
        f"dead-letter body has keys {sorted(event)!r} with a "
        f"{len(event.get('MessageBody') or '')}-byte MessageBody, expected the whole "
        f"{_QUEUE_LIMIT + 1}-byte input and QueueUrl {small_url!r}"
    )
    got = {k: v.get("StringValue") for k, v in (dead.get("MessageAttributes") or {}).items()}
    assert (got.get("ERROR_CODE"), got.get("ERROR_MESSAGE")) == (
        _SQS_REFUSAL_CODE,
        _SQS_REFUSAL_MESSAGE,
    ), f"dead-letter error is {(got.get('ERROR_CODE'), got.get('ERROR_MESSAGE'))!r}"
    assert got.get("SCHEDULE_ARN") == over_arn, (
        f"SCHEDULE_ARN is {got.get('SCHEDULE_ARN')!r}, expected the over-limit schedule's ARN"
    )
    assert got.get("TARGET_ARN") == small_arn, (
        f"TARGET_ARN is {got.get('TARGET_ARN')!r}, expected the size-limited queue's ARN"
    )
    # The dead-letter body above carries the whole input, so the event says it was not truncated.
    assert got.get("IS_PAYLOAD_TRUNCATED") == "false", (
        f"IS_PAYLOAD_TRUNCATED is {got.get('IS_PAYLOAD_TRUNCATED')!r}, expected 'false' for an "
        f"untruncated {_QUEUE_LIMIT + 1}-byte input"
    )

    # Both schedules fired at one instant; the at-limit arrival bounds the over-limit one.
    for url, what in ((small_url, "target queue"), (dlq_url, "dead-letter queue")):
        extra = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        assert not extra.get("Messages"), (
            f"the {what} holds {len(extra['Messages'])} more message(s) of sizes "
            f"{[len(m['Body']) for m in extra['Messages']]!r}; each schedule fires once"
        )


def _body_of_size(marker: str, size: int) -> str:
    """A JSON object holding `marker`, padded to exactly `size` UTF-8 bytes."""
    shell = json.dumps({"marker": marker, "pad": ""})
    body = json.dumps({"marker": marker, "pad": "p" * (size - len(shell.encode()))})
    assert len(body.encode()) == size, f"built a {len(body.encode())}-byte body, wanted {size}"
    return body


def _queue(ctx, attributes: dict) -> tuple[str, str]:
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-sizeq-"),
        Attributes=attributes,
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_NOT_FOUND))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]
    return url, arn["QueueArn"]


def _execution_role(ctx, queue_arns: list[str]) -> str:
    """A role the scheduler service assumes, allowed to send only to `queue_arns`."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-sizerole-")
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
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    allow = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arns}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(
        _teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="send"), "NoSuchEntity"
        )
    )
    return arn


def _instant(lead_s: int) -> str:
    """A one-time schedule expression `lead_s` seconds from now, in UTC."""
    at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=lead_s)
    return f"at({at.strftime('%Y-%m-%dT%H:%M:%S')})"


def _schedule(ctx, expression: str, target: dict, state: str = "ENABLED") -> str:
    """Create a one-time schedule, retrying only while the scheduler cannot yet assume the role."""
    sch = ctx.client("scheduler")
    name = ctx.unique_name("sim2real-xsvc-size-")
    deadline = time.monotonic() + _ROLE_READY_BUDGET_S
    for attempt in range(10):
        try:
            sch.create_schedule(
                Name=name,
                ScheduleExpression=expression,
                ScheduleExpressionTimezone="UTC",
                FlexibleTimeWindow={"Mode": "OFF"},
                ActionAfterCompletion="NONE",
                State=state,
                Target=target,
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (
                (err["Code"], err.get("Message")) != ("ValidationException", _ROLE_NOT_ASSUMABLE)
                or attempt == 9
                or time.monotonic() >= deadline
            ):
                raise
            time.sleep(min(2**attempt, 20))
    ctx.on_cleanup(
        _teardown(lambda n=name: sch.delete_schedule(Name=n), "ResourceNotFoundException")
    )
    return name


def _next_message(ctx, url: str, what: str) -> dict:
    """Long-poll `url` for one message and delete it; raise when none arrives in the budget."""
    sqs = ctx.client("sqs")
    left = ctx.time_left()
    budget = _ARRIVAL_BUDGET_S if left is None else min(_ARRIVAL_BUDGET_S, max(left - 30, 0))
    deadline = time.monotonic() + budget
    while time.monotonic() < deadline:
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=10, MessageAttributeNames=["All"]
        ).get("Messages")
        if got:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=got[0]["ReceiptHandle"])
            return got[0]
    raise AssertionError(f"{what}: nothing arrived within {budget:.0f}s")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
