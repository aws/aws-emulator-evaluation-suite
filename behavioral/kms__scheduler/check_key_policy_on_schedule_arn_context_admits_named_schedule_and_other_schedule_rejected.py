"""key-policy-on-schedule-arn-context-admits-named-schedule-and-other-schedule-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-policy-on-schedule-arn-context-admits-named-schedule-and-other-schedule-rejected"
GROUP = "kms-encryption-context"
SERVICES = ["kms", "scheduler"]

_CONTEXT_KEY = "aws:scheduler:schedule:arn"
_TAG = {"sim2real": "kms-schedule-context"}
_DELIVERY_BUDGET_S = 240.0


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _key_refusal(key_arn: str) -> str:
    return (f"Unable to access the KMS key {key_arn}. Check that the key exists, and that the IAM "
            "principal you use to call EventBridge Scheduler has permission to access the key, "
            "then try again.")


def _key_policy(account: str, partition: str, allowed_arns: list[str]) -> str:
    """Account-administered key whose data-key use is denied outside the listed schedule ARNs."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdministers", "Effect": "Allow",
             "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "OnlyListedSchedules", "Effect": "Deny", "Principal": "*",
             "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*",
             "Condition": {"StringNotEquals": {f"kms:EncryptionContext:{_CONTEXT_KEY}": allowed_arns}}},
        ],
    })


def _schedule_key(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _delete_schedule(sch, name: str, group: str) -> None:
    """Delete the schedule, then read until it is gone, so the key outlives every use of it."""
    _teardown(lambda: sch.delete_schedule(Name=name, GroupName=group), "ResourceNotFoundException")()
    for _ in range(30):
        try:
            sch.get_schedule(Name=name, GroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"schedule {name} still reads back 60s after its delete")


def _await_body(sqs, url: str, want: str, budget_s: float) -> list[str]:
    """Bodies received from ``url`` until one equals ``want``; raises when the budget runs out."""
    seen: list[str] = []
    deadline = time.monotonic() + budget_s
    while True:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=10).get("Messages", []):
            seen.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if want in seen:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"no delivery of {want!r} within {budget_s}s; received {seen!r}")


# timing:real-time — schedule: 30 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags("axis:rejection", "cap:c4", "cap:c7", "concern:eventing", "concern:negative-classes",
      "plane:control", "timing:real-time")
def run(ctx) -> None:
    """Scheduler uses a customer key under the context aws:scheduler:schedule:arn = the schedule's
    ARN, so a key policy keyed on that ARN admits the named schedule, which delivers, and refuses
    CreateSchedule for any other name until the policy lists it.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/encryption-rest.html
    """
    kms = ctx.client("kms")
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    key = kms.create_key(Description="sim2real-xsvc schedule context key",
                         Tags=[{"TagKey": k, "TagValue": v} for k, v in _TAG.items()])
    key_arn = key["KeyMetadata"]["Arn"]
    key_id = key["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda kid=key_id: _schedule_key(kms, kid))
    m = re.fullmatch(rf"arn:([^:]+):kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}", key_arn)
    assert m, f"key ARN has an unexpected shape: {key_arn!r}"
    partition = m.group(1)

    queue_name = ctx.unique_name("sim2real-xsvc-ctxq-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https://[^/]+/{ctx.account}/{re.escape(queue_name)}", queue_url), (
        f"queue URL has an unexpected shape: {queue_url!r}")
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert queue_arn == f"arn:{partition}:sqs:{ctx.region}:{ctx.account}:{queue_name}", (
        f"queue ARN has an unexpected shape: {queue_arn!r}")

    group = ctx.unique_name("sim2real-xsvc-ctxg-")
    sch.create_schedule_group(Name=group, Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])
    ctx.on_cleanup(_teardown(lambda g=group: sch.delete_schedule_group(Name=g),
                             "ResourceNotFoundException"))

    admitted = ctx.unique_name("sim2real-xsvc-ctxa-")
    other = ctx.unique_name("sim2real-xsvc-ctxb-")
    admitted_arn = f"arn:{partition}:scheduler:{ctx.region}:{ctx.account}:schedule/{group}/{admitted}"
    other_arn = f"arn:{partition}:scheduler:{ctx.region}:{ctx.account}:schedule/{group}/{other}"
    kms.put_key_policy(KeyId=key_id, PolicyName="default",
                       Policy=_key_policy(ctx.account, partition, [admitted_arn]))

    role_name = ctx.unique_name("sim2real-xsvc-ctxr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert role_arn == f"arn:{partition}:iam::{ctx.account}:role/{role_name}", (
        f"role ARN has an unexpected shape: {role_arn!r}")
    iam.put_role_policy(RoleName=role_name, PolicyName="deliver", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
            {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arn}]}))
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role_policy(RoleName=r, PolicyName="deliver"),
                             "NoSuchEntity"))

    admitted_body = json.dumps({"marker": ctx.unique_name("ctx-admitted-")})
    other_body = json.dumps({"marker": ctx.unique_name("ctx-other-")})

    def create(name: str, body: str, state: str):
        return sch.create_schedule(
            Name=name, GroupName=group, ScheduleExpression="rate(1 minute)", State=state,
            FlexibleTimeWindow={"Mode": "OFF"}, KmsKeyArn=key_arn,
            Target={"Arn": queue_arn, "RoleArn": role_arn, "Input": body,
                    "RetryPolicy": {"MaximumRetryAttempts": 0}})

    # The execution role may be refused by Scheduler until IAM has propagated it.
    for attempt in range(10):
        try:
            got = create(admitted, admitted_body, "ENABLED")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9 \
                    or "role" not in exc.response["Error"].get("Message", "").lower():
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda n=admitted: _delete_schedule(sch, n, group))
    assert got["ScheduleArn"] == admitted_arn, (
        f"schedule ARN {got['ScheduleArn']!r} differs from the ARN the key policy names {admitted_arn!r}")

    read = sch.get_schedule(Name=admitted, GroupName=group)
    assert (read["KmsKeyArn"], read["Target"]["Input"]) == (key_arn, admitted_body), (
        f"GetSchedule returned key {read.get('KmsKeyArn')!r} and input {read['Target'].get('Input')!r}")

    ctx.on_cleanup(lambda n=other: _delete_schedule(sch, n, group))
    code, message = _refusal(lambda: create(other, other_body, "DISABLED"))
    assert (code, message) == ("ValidationException", _key_refusal(key_arn)), (
        f"CreateSchedule for a name the key policy omits returned {(code, message)!r}")
    absent = _refusal(lambda: sch.get_schedule(Name=other, GroupName=group))
    assert absent == ("ResourceNotFoundException", f"Schedule {other} does not exist."), (
        f"the refused schedule reads back as {absent!r}")

    seen = _await_body(sqs, queue_url, admitted_body, _DELIVERY_BUDGET_S)
    assert set(seen) == {admitted_body}, f"the queue received {seen!r}, only {admitted_body!r} expected"

    kms.put_key_policy(KeyId=key_id, PolicyName="default",
                       Policy=_key_policy(ctx.account, partition, [admitted_arn, other_arn]))
    # A key policy change takes effect eventually; the identical create is retried until it does.
    for attempt in range(10):
        try:
            created = create(other, other_body, "DISABLED")
            break
        except ClientError as exc:
            err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if err != ("ValidationException", _key_refusal(key_arn)) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert created["ScheduleArn"] == other_arn, f"schedule ARN {created['ScheduleArn']!r} != {other_arn!r}"
    other_read = sch.get_schedule(Name=other, GroupName=group)
    assert (other_read["State"], other_read["Target"]["Input"]) == ("DISABLED", other_body), (
        f"the now-listed schedule reads back as state {other_read['State']!r}, "
        f"input {other_read['Target'].get('Input')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
