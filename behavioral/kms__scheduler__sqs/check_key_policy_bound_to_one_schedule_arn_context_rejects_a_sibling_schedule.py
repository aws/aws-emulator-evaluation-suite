"""key-policy-bound-to-one-schedule-arn-context-rejects-a-sibling-schedule."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-policy-bound-to-one-schedule-arn-context-rejects-a-sibling-schedule"
GROUP = "kms-encryption"
SERVICES = ["kms", "scheduler", "sqs"]

_TRIES = 10
_DELIVERY_BUDGET_S = 240
_CONTEXT_KEY = "kms:EncryptionContext:aws:scheduler:schedule:arn"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_schedule(sch, name: str) -> None:
    """Delete the schedule and read until it is gone, so the key it used outlives it."""
    try:
        sch.delete_schedule(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(_TRIES):
        try:
            sch.get_schedule(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"schedule {name} still reads back after its delete")


def _context_bound_key(ctx, kms, root: str, schedule_arn: str) -> str:
    """A key whose policy denies every use whose schedule-ARN encryption context is not ``schedule_arn``."""
    policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "AccountAdministers", "Effect": "Allow", "Principal": {"AWS": root},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "OnlyThatSchedule", "Effect": "Deny", "Principal": {"AWS": root},
         "Action": ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*",
         "Condition": {"StringNotEquals": {_CONTEXT_KEY: schedule_arn}}},
    ]}
    meta = kms.create_key(Description=ctx.unique_name("sim2real-xsvc-ctxkey-"),
                          Policy=json.dumps(policy),
                          Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    ctx.on_cleanup(lambda kid=meta["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7))
    return meta["Arn"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Scheduler sends its schedule's ARN as the aws:scheduler:schedule:arn encryption context, so a
    key policy keyed on it encrypts and delivers for that schedule and refuses a sibling schedule.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/encryption-rest.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    sch = ctx.client("scheduler")

    partition = sch.meta.partition
    root = f"arn:{partition}:iam::{ctx.account}:root"
    chosen = ctx.unique_name("sim2real-xsvc-ctx-chosen-")
    sibling = ctx.unique_name("sim2real-xsvc-ctx-sibling-")
    chosen_arn = f"arn:{partition}:scheduler:{ctx.region}:{ctx.account}:schedule/default/{chosen}"
    key_arn = _context_bound_key(ctx, kms, root, chosen_arn)

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-ctx-q-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role_name = ctx.unique_name("sim2real-xsvc-ctx-exec-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="deliver",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
            {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arn}]}),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="deliver"),
                             "NoSuchEntity"))

    def shape() -> dict:
        """The schedule body, firing once a fixed lead after the moment it is sent."""
        fire_at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=75)
        return {"KmsKeyArn": key_arn, "State": "ENABLED", "FlexibleTimeWindow": {"Mode": "OFF"},
                "ScheduleExpression": f"at({fire_at.strftime('%Y-%m-%dT%H:%M:%S')})",
                "ScheduleExpressionTimezone": "UTC",
                "Target": {"Arn": queue_arn, "RoleArn": role_arn,
                           "Input": json.dumps({"from": "<aws.scheduler.schedule-arn>"})}}

    for attempt in range(_TRIES):
        try:
            # The fire time is taken per attempt, so an IAM-propagation retry never sends a past one.
            created = sch.create_schedule(Name=chosen, **shape())
            break
        except ClientError as exc:
            # A just-created execution role is refused as not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == _TRIES - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _drop_schedule(sch, chosen))
    assert created["ScheduleArn"] == chosen_arn, (
        f"the schedule ARN is not the one the key policy names: {created['ScheduleArn']!r}"
    )

    refused = _refusal(lambda: sch.create_schedule(Name=sibling, **shape()))
    expected = ("ValidationException",
                f"Unable to access the KMS key {key_arn}. Check that the key exists, and that the "
                "IAM principal you use to call EventBridge Scheduler has permission to access the "
                "key, then try again.")
    assert refused == expected, f"CreateSchedule for the sibling schedule answered {refused!r}"
    gone = _refusal(lambda: sch.get_schedule(Name=sibling))
    assert gone == ("ResourceNotFoundException", f"Schedule {sibling} does not exist."), (
        f"the refused sibling schedule reads back as {gone!r}"
    )

    bodies: list[str] = []
    deadline = time.monotonic() + _DELIVERY_BUDGET_S
    while not bodies:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        bodies = [m["Body"] for m in got.get("Messages", [])]
        if not bodies and time.monotonic() > deadline:
            raise AssertionError(
                f"the schedule the key policy admits delivered nothing within {_DELIVERY_BUDGET_S}s"
            )
    assert len(bodies) == 1, f"the queue received {len(bodies)} messages, expected one"
    delivered = json.loads(bodies[0])
    assert delivered == {"from": chosen_arn}, (
        f"the delivered input has keys {sorted(delivered)!r}; its schedule ARN matches the admitted "
        f"schedule: {delivered.get('from') == chosen_arn}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
