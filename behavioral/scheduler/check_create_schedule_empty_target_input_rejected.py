"""create-schedule-empty-target-input-rejected."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-empty-target-input-rejected"
GROUP = "validation"
SERVICES = ["scheduler"]

_ROLE_NOT_READY = (
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
)


def _cleanup(delete, *missing_codes):
    """Wrap ``delete`` so that only the resource's own not-found codes are swallowed."""

    def _do() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing_codes:
                return
            raise

    return _do


def _rejection(fn):
    """Return ``(code, message)`` of the refusal; an accepted request raises AssertionError."""
    try:
        res = fn()
    except ClientError as exc:
        e = exc.response["Error"]
        return e["Code"], e.get("Message", "")
    raise AssertionError(f"no refusal came back, the service returned {res!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A target Input of one character is kept verbatim, while an empty Input string is
    refused by CreateSchedule rather than treated as absent, and no schedule exists after.
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")
    unvalidated = ctx.client("scheduler", config=Config(parameter_validation=False))

    q_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-einp-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_cleanup(
        lambda: sqs.delete_queue(QueueUrl=q_url), "AWS.SimpleQueueService.NonExistentQueue"
    ))
    q_arn = sqs.get_queue_attributes(QueueUrl=q_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    role_name = ctx.unique_name("sim2real-einp-role-")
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
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="queue-send",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": q_arn}],
        }),
    )
    ctx.on_cleanup(_cleanup(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="queue-send"), "NoSuchEntity"
    ))

    # Disabled and a month out, so no delivery can happen during the check.
    fire_at = (datetime.now(timezone.utc) + timedelta(days=31)).strftime("%Y-%m-%dT%H:%M:%S")

    def _make(client, name, payload):
        return client.create_schedule(
            Name=name,
            ScheduleExpression=f"at({fire_at})",
            State="DISABLED",
            FlexibleTimeWindow={"Mode": "OFF"},
            Target={"Arn": q_arn, "RoleArn": role_arn, "Input": payload},
        )

    kept = ctx.unique_name("sim2real-einp-one-")
    ctx.on_cleanup(_cleanup(lambda: sch.delete_schedule(Name=kept), "ResourceNotFoundException"))
    for attempt in range(10):
        try:
            _make(sch, kept, "a")
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or err.get("Message") != _ROLE_NOT_READY:
                raise
            if attempt == 9:
                raise
            # A new role reaches the scheduler only after IAM propagation, which has no status.
            time.sleep(min(2 ** attempt, 20))
    stored = sch.get_schedule(Name=kept)["Target"]["Input"]
    assert stored == "a", f"a one-character Input read back as {stored!r}"

    blank = ctx.unique_name("sim2real-einp-blank-")
    ctx.on_cleanup(_cleanup(lambda: sch.delete_schedule(Name=blank), "ResourceNotFoundException"))
    got = _rejection(lambda: _make(unvalidated, blank, ""))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '' at 'target.input' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    ), f"an empty Input string was answered with {got!r}"

    missing = _rejection(lambda: sch.get_schedule(Name=blank))
    assert missing == ("ResourceNotFoundException", f"Schedule {blank} does not exist."), (
        f"the schedule refused for its empty Input reads back as {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
