"""customer-managed-key-schedule-delivers-a-262144-byte-input-intact."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "customer-managed-key-schedule-delivers-a-262144-byte-input-intact"
GROUP = "encryption"
SERVICES = ["scheduler"]

_INPUT_BYTES = 262144
_FIRE_LEAD_S = 70
_DELIVERY_BUDGET_S = 180.0
_ROLE_ATTEMPTS = 10


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_schedule(ctx, sch, name: str, group: str):
    """Delete the schedule and wait until a read no longer finds it, before its key is retired."""

    def run_undo() -> None:
        try:
            sch.delete_schedule(Name=name, GroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        deadline = time.monotonic() + min(40.0, ctx.time_left() or 40.0)
        while True:
            try:
                sch.get_schedule(Name=name, GroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError("the schedule was still readable after its delete")
            time.sleep(2)

    return run_undo


def _make_key(ctx, kms) -> str:
    key = kms.create_key(
        Description="sim2real scheduler payload key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key["KeyId"], PendingWindowInDays=7))
    return key["Arn"]


def _make_queue(ctx, sqs) -> tuple[str, str]:
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-sched-cmkq-"),
        Attributes={"MaximumMessageSize": str(_INPUT_BYTES)},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _make_role(ctx, iam, queue_arn: str, key_arn: str) -> str:
    name = ctx.unique_name("sim2real-sched-cmkrole-")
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
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
            {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="deliver", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver"), "NoSuchEntity"))
    return arn


def _create_when_role_assumable(sch, **kwargs) -> None:
    """CreateSchedule, retried while the new role is not yet assumable (IAM propagation)."""
    for attempt in range(_ROLE_ATTEMPTS):
        try:
            sch.create_schedule(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == _ROLE_ATTEMPTS - 1:
                raise
            time.sleep(min(2 ** attempt, 8))


def _receive_one(ctx, sqs, url: str) -> list[dict]:
    """Messages on the queue, polled until the first arrives within the delivery budget."""
    budget = min(_DELIVERY_BUDGET_S, (ctx.time_left() or _DELIVERY_BUDGET_S) - 45)
    deadline = time.monotonic() + budget
    while time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        if got.get("Messages"):
            return got["Messages"]
    raise AssertionError(f"the one-time schedule delivered nothing within {budget:.0f}s")


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A schedule encrypted with a customer managed key stores a 262,144-byte Input, returns it
    decrypted byte-exact, and delivers exactly those bytes to its target when it fires.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/encryption-rest.html
    """
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    kms = ctx.client("kms")

    key_arn = _make_key(ctx, kms)
    url, queue_arn = _make_queue(ctx, sqs)
    role_arn = _make_role(ctx, iam, queue_arn, key_arn)

    group = ctx.unique_name("sim2real-sched-cmkgrp-")
    sch.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule_group(Name=group), "ResourceNotFoundException"))

    name = ctx.unique_name("sim2real-sched-cmk-")
    head = f"{name}:"
    payload = head + "".join(chr(ord("a") + i % 26) for i in range(_INPUT_BYTES - len(head)))
    assert len(payload.encode()) == _INPUT_BYTES, f"built a payload of {len(payload.encode())} bytes"

    fire_at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=_FIRE_LEAD_S)
    _create_when_role_assumable(
        sch, Name=name, GroupName=group, KmsKeyArn=key_arn,
        ScheduleExpression="at(" + fire_at.strftime("%Y-%m-%dT%H:%M:%S") + ")",
        ScheduleExpressionTimezone="UTC", FlexibleTimeWindow={"Mode": "OFF"},
        ActionAfterCompletion="NONE",
        Target={"Arn": queue_arn, "RoleArn": role_arn, "Input": payload},
    )
    ctx.on_cleanup(_delete_schedule(ctx, sch, name, group))

    stored = sch.get_schedule(Name=name, GroupName=group)
    assert stored.get("KmsKeyArn") == key_arn, (
        f"GetSchedule reported KmsKeyArn {stored.get('KmsKeyArn')!r}, not the key the schedule was created with"
    )
    echoed = stored["Target"]["Input"]
    assert echoed == payload, (
        f"GetSchedule returned an Input of {len(echoed.encode())} bytes starting {echoed[:40]!r}; "
        f"expected the {_INPUT_BYTES}-byte payload decrypted unchanged"
    )

    messages = _receive_one(ctx, sqs, url)
    bodies = {m["Body"] for m in messages}
    assert bodies == {payload}, (
        f"the target received {len(messages)} message(s) of sizes {sorted(len(b) for b in bodies)!r}; "
        f"expected only the {_INPUT_BYTES}-byte Input"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
