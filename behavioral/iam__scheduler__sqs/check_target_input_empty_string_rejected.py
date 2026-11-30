"""target-input-empty-string-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "target-input-empty-string-rejected"
GROUP = "target-input"
SERVICES = ["iam", "scheduler", "sqs"]

_TAG_KEY, _TAG_VALUE = "sim2real", "scheduler-input-minimum"
_TRUST_REFUSAL = (
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
)


def _expect_error(call) -> tuple[str, str]:
    """The (code, message) a refused ``call`` returns; a success fails the check."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {outcome!r}")


def _undo(delete, *absent_codes: str):
    """Run ``delete``; only the resource's own absent codes are taken as already gone."""

    def _go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _go


def _remove_role(iam, role_name: str) -> None:
    for inline in iam.list_role_policies(RoleName=role_name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role_name, PolicyName=inline)
    iam.delete_role(RoleName=role_name)


def _soon_at(min_lead_s: int) -> str:
    """``at()`` for the first whole UTC second at least ``min_lead_s`` seconds away."""
    t = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=min_lead_s)
    t = t.replace(microsecond=0) + datetime.timedelta(seconds=1)
    return "at(" + t.strftime("%Y-%m-%dT%H:%M:%S") + ")"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A schedule's Target.Input must be at least one character: an empty Input is refused and
    stores no schedule, while a one-character Input reaches the SQS target as the exact body.
    """
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    sched = ctx.client("scheduler")
    raw_sched = ctx.client("scheduler", config=Config(parameter_validation=False))

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-input-min-"), tags={_TAG_KEY: _TAG_VALUE}
    )["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]

    role_name = ctx.unique_name("sim2real-input-min-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "scheduler.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
        Tags=[{"Key": _TAG_KEY, "Value": _TAG_VALUE}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _remove_role(iam, role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="queue-send",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": arn}]}),
    )

    empty_name = ctx.unique_name("sim2real-input-empty-")
    ctx.on_cleanup(_undo(lambda: sched.delete_schedule(Name=empty_name),
                         "ResourceNotFoundException"))
    refused = _expect_error(lambda: raw_sched.create_schedule(
        Name=empty_name, ScheduleExpression="at(2099-06-01T12:00:00)", State="DISABLED",
        FlexibleTimeWindow={"Mode": "OFF"},
        Target={"Arn": arn, "RoleArn": role_arn, "Input": ""},
    ))
    assert refused == (
        "ValidationException",
        "1 validation error detected: Value '' at 'target.input' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    ), f"an empty Target.Input answered {refused!r}"
    lookup = _expect_error(lambda: sched.get_schedule(Name=empty_name))
    assert lookup == ("ResourceNotFoundException", f"Schedule {empty_name} does not exist."), (
        f"GetSchedule after the refused create answered {lookup!r}"
    )

    one_char = "Q"
    sent_name = ctx.unique_name("sim2real-input-one-")
    for attempt in range(10):
        try:
            sched.create_schedule(
                Name=sent_name, ScheduleExpression=_soon_at(15), State="ENABLED",
                FlexibleTimeWindow={"Mode": "OFF"},
                Target={"Arn": arn, "RoleArn": role_arn, "Input": one_char},
            )
            break
        except ClientError as exc:
            # A new role is refused until IAM propagates its trust policy.
            if (exc.response["Error"]["Code"], exc.response["Error"]["Message"]) != (
                    "ValidationException", _TRUST_REFUSAL):
                raise
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("the scheduler never accepted the new role")
    ctx.on_cleanup(_undo(lambda: sched.delete_schedule(Name=sent_name),
                         "ResourceNotFoundException"))
    kept = sched.get_schedule(Name=sent_name)["Target"]["Input"]
    assert kept == one_char, f"GetSchedule returned Input {kept!r}, expected {one_char!r}"

    # The schedule fires about 15 s after its create, then the send lands soon after.
    give_up = time.monotonic() + 240
    bodies: list[str] = []
    while not bodies:
        assert time.monotonic() < give_up, "the one-character Input was never delivered"
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=20)
        for m in got.get("Messages", []):
            bodies.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    assert set(bodies) == {one_char}, f"the queue received {bodies!r}, expected only {one_char!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
