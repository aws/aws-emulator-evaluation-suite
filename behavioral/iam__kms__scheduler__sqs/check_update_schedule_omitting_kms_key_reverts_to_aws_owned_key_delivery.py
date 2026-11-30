"""update-schedule-omitting-kms-key-reverts-to-aws-owned-key-delivery."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-omitting-kms-key-reverts-to-aws-owned-key-delivery"
GROUP = "encryption"
SERVICES = ["iam", "kms", "scheduler", "sqs"]

_ASSUME_WAIT_S = 120
_ARRIVAL_WAIT_S = 200


@tags(
    "axis:happy-path", "cap:c4", "concern:eventing", "concern:data-plane",
    "concern:representation", "dp:api", "plane:data", "plane:control",
)
def run(ctx) -> None:
    """A schedule made with a customer managed key and then updated without KmsKeyArn drops the key:
    GetSchedule reports no KmsKeyArn, and the schedule delivers its input through a role with no KMS
    permission.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/encryption-rest.html
    Reference: https://docs.aws.amazon.com/scheduler/latest/APIReference/API_UpdateSchedule.html
    """
    kms = ctx.client("kms")
    sqs = ctx.client("sqs")
    sch = ctx.client("scheduler")

    key_id = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-owned-fallback-"),
        Tags=[{"TagKey": "sim2real", "TagValue": "true"}],
    )["KeyMetadata"]["KeyId"]
    # Registered first so it runs last, after the schedule is confirmed gone.
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7))
    key_arn = kms.describe_key(KeyId=key_id)["KeyMetadata"]["Arn"]

    inbox_url, inbox_arn = _queue(ctx, sqs, "sim2real-xsvc-owned-in-")
    role_arn = _send_only_role(ctx, [inbox_arn])

    name = ctx.unique_name("sim2real-xsvc-owned-sch-")
    body = ctx.unique_name("payload-")
    target = {"Arn": inbox_arn, "RoleArn": role_arn, "Input": body}
    _create_when_assumable(sch, Name=name, KmsKeyArn=key_arn, Target=target,
                           ScheduleExpression="rate(7 days)", State="DISABLED",
                           FlexibleTimeWindow={"Mode": "OFF"})
    ctx.on_cleanup(lambda: _delete_schedule_and_wait(sch, name))
    assert sch.get_schedule(Name=name).get("KmsKeyArn") == key_arn, (
        "GetSchedule did not report the customer managed key the schedule was created with"
    )

    due = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=40)
    sch.update_schedule(
        Name=name, Target=target, State="ENABLED", FlexibleTimeWindow={"Mode": "OFF"},
        ScheduleExpression=f"at({due.strftime('%Y-%m-%dT%H:%M:%S')})",
        ScheduleExpressionTimezone="UTC",
    )
    updated = sch.get_schedule(Name=name)
    assert "KmsKeyArn" not in updated, (
        f"an UpdateSchedule without KmsKeyArn kept KmsKeyArn {updated.get('KmsKeyArn')!r}"
    )
    assert updated["State"] == "ENABLED", f"updated schedule is {updated['State']!r}"

    bodies = []
    stop = time.monotonic() + _ARRIVAL_WAIT_S
    while not bodies:
        got = sqs.receive_message(QueueUrl=inbox_url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        bodies = [m["Body"] for m in got.get("Messages", [])]
        if not bodies and time.monotonic() > stop:
            raise AssertionError(
                f"the updated schedule delivered nothing to its queue within {_ARRIVAL_WAIT_S}s"
            )
    assert bodies == [body], f"the queue received {bodies!r}, expected exactly [{body!r}]"


def _queue(ctx, sqs, prefix: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags={"sim2real": "true"})["QueueUrl"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: sqs.delete_queue(QueueUrl=url),
                                    "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _gone_ok(undo, code: str) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _send_only_role(ctx, queue_arns: list[str]) -> str:
    """Execution role allowed sqs:SendMessage to the given queues and nothing in KMS."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-owned-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    iam.put_role_policy(RoleName=role, PolicyName="send", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arns}],
    }))
    return arn


def _drop_role(iam, role: str) -> None:
    try:
        for p in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=p)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_when_assumable(sch, **kwargs) -> None:
    """CreateSchedule, retried only while the new role cannot yet be assumed."""
    stop = time.monotonic() + _ASSUME_WAIT_S
    for attempt in range(10):
        try:
            sch.create_schedule(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume" not in err.get("Message", "").lower():
                raise
            if attempt == 9 or time.monotonic() > stop:
                raise
        time.sleep(min(2 ** attempt, 15))


def _delete_schedule_and_wait(sch, name: str) -> None:
    """Delete the schedule and poll until GetSchedule reports it gone."""
    _gone_ok(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException")
    for _ in range(30):
        try:
            sch.get_schedule(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"schedule {name} still readable after its delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
