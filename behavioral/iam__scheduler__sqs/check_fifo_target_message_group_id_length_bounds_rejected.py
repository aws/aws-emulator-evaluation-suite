"""fifo-target-message-group-id-length-bounds-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-target-message-group-id-length-bounds-rejected"
GROUP = "target-parameters"
SERVICES = ["iam", "scheduler", "sqs"]

_TAG = {"Key": "sim2real", "Value": "scheduler-fifo-group-bounds"}


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; raises itself if ``fn`` succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone_codes: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _at_expression(lead_s: int) -> str:
    """A one-time ``at()`` expression for the first whole second at least ``lead_s`` from now."""
    when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=lead_s)
    when = when.replace(microsecond=0) + datetime.timedelta(seconds=1)
    return f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})"


_UNASSUMABLE = ("The execution role you provide must allow AWS EventBridge Scheduler to assume "
                "the role.")


def _create_once_role_is_assumable(scheduler, request) -> None:
    """CreateSchedule checks the role's trust at once, so a new role is retried while IAM
    propagates it; ``request()`` is rebuilt each attempt so its start time stays ahead."""
    for attempt in range(10):
        try:
            scheduler.create_schedule(**request())
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err["Message"]) != ("ValidationException", _UNASSUMABLE):
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the new role never became assumable by the scheduler")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A FIFO SQS target takes a MessageGroupId of 1 to 128 characters: 128 is delivered as the
    message's group, while an empty one and one of 129 are refused and leave no schedule behind.
    """
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    scheduler = ctx.client("scheduler")
    unchecked = ctx.client("scheduler", config=Config(parameter_validation=False))

    queue_name = ctx.unique_name("sim2real-grp-bounds-") + ".fifo"
    queue_url = sqs.create_queue(
        QueueName=queue_name,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={_TAG["Key"]: _TAG["Value"]},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-grp-bounds-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="send-to-own-queue",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
        }),
    )

    def _target(group_id: str, body: str) -> dict:
        return {"Arn": queue_arn, "RoleArn": role_arn, "Input": body,
                "SqsParameters": {"MessageGroupId": group_id}}

    far_future = "at(2099-01-01T00:00:00)"
    refused = {"empty": "", "too-long": "g" * 129}
    for label, group_id in refused.items():
        name = ctx.unique_name(f"sim2real-grp-{label}-")
        ctx.on_cleanup(_teardown(lambda n=name: scheduler.delete_schedule(Name=n),
                                 "ResourceNotFoundException"))
        got = _refusal(lambda n=name, g=group_id: unchecked.create_schedule(
            Name=n, ScheduleExpression=far_future, State="DISABLED",
            FlexibleTimeWindow={"Mode": "OFF"}, Target=_target(g, "refused")))
        if label == "empty":
            expected_msg = (
                f"1 validation error detected: Value '{group_id}' at "
                "'target.sqsParameters.messageGroupId' failed to satisfy constraint: "
                "Member must have length greater than or equal to 1"
            )
        else:
            expected_msg = (
                f"1 validation error detected: Value '{group_id}' at "
                "'target.sqsParameters.messageGroupId' failed to satisfy constraint: "
                "Member must have length less than or equal to 128"
            )
        assert got == ("ValidationException", expected_msg), (
            f"a {len(group_id)}-character MessageGroupId answered {got!r}"
        )
        missing = _refusal(lambda n=name: scheduler.get_schedule(Name=n))
        assert missing == ("ResourceNotFoundException", f"Schedule {name} does not exist."), (
            f"after the refused create of {label!r}, GetSchedule answered {missing!r}"
        )

    longest = "".join(chr(ord("a") + i % 26) for i in range(128))
    body = json.dumps({"probe": ctx.unique_name("payload-")})
    accepted = ctx.unique_name("sim2real-grp-max-")
    _create_once_role_is_assumable(scheduler, lambda: dict(
        Name=accepted, ScheduleExpression=_at_expression(15), State="ENABLED",
        FlexibleTimeWindow={"Mode": "OFF"}, Target=_target(longest, body),
    ))
    ctx.on_cleanup(_teardown(lambda: scheduler.delete_schedule(Name=accepted),
                             "ResourceNotFoundException"))
    stored = scheduler.get_schedule(Name=accepted)["Target"]["SqsParameters"]["MessageGroupId"]
    assert stored == longest, f"GetSchedule kept a {len(stored)}-character group id, not 128"

    # The one-time schedule fires about 15 s from its create; delivery follows soon after.
    deadline = time.monotonic() + 240
    delivered = []
    while not delivered:
        assert time.monotonic() < deadline, "the 128-character group schedule delivered nothing"
        delivered = sqs.receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=20,
            MessageSystemAttributeNames=["MessageGroupId"],
        ).get("Messages", [])
    for message in delivered:
        assert message["Body"] == body, f"delivered body {message['Body']!r}, expected {body!r}"
        group = message["Attributes"]["MessageGroupId"]
        assert group == longest, f"delivered group id has {len(group)} characters and differs"
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
