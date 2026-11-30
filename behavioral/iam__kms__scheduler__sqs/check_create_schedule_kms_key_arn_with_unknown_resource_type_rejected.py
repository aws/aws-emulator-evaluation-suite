"""create-schedule-kms-key-arn-with-unknown-resource-type-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-kms-key-arn-with-unknown-resource-type-rejected"
GROUP = "validation"
SERVICES = ["iam", "kms", "scheduler", "sqs"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _swallow_missing(undo, *gone_codes: str):
    """Cleanup that runs ``undo()``; only the listed not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _own_key(ctx, kms) -> str:
    """A symmetric key of the check's own, scheduled for deletion by the last cleanup to run."""
    meta = kms.create_key(
        Description=f"sim2real {CHECK}",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_swallow_missing(
        lambda k=meta["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException"))
    return meta["Arn"]


def _own_queue(ctx, sqs) -> str:
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-kmspat-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_swallow_missing(lambda u=url: sqs.delete_queue(QueueUrl=u),
                                    "AWS.SimpleQueueService.NonExistentQueue"))
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]


def _sender_role(ctx, iam, queue_arn: str) -> str:
    """A role EventBridge Scheduler may assume, allowed to send only to ``queue_arn``."""
    role = ctx.unique_name("sim2real-behav-kmspat-r-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    send = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="send", PolicyDocument=json.dumps(send))
    ctx.on_cleanup(_swallow_missing(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="send"), "NoSuchEntity"))
    return arn


def _create_once_role_visible(sch, **request):
    """CreateSchedule, retried with backoff only while the new role has not yet propagated."""
    for attempt in range(10):
        try:
            return sch.create_schedule(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "execution role" not in err["Message"] or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 10))


def _drop_schedule(sch, name: str) -> None:
    """Delete the schedule and poll until GetSchedule no longer finds it, so the key outlives it."""
    sch.delete_schedule(Name=name)
    for attempt in range(10):
        try:
            sch.get_schedule(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"schedule {name!r} was still readable after its delete")


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSchedule encrypts with a customer key named by its key ARN, and refuses the same ARN
    with the resource type changed from key to keys as a pattern violation, creating nothing.
    """
    kms, sqs, iam = ctx.client("kms"), ctx.client("sqs"), ctx.client("iam")
    sch = ctx.client("scheduler")
    key_arn = _own_key(ctx, kms)
    queue_arn = _own_queue(ctx, sqs)
    role_arn = _sender_role(ctx, iam, queue_arn)
    good_name = ctx.unique_name("sim2real-behav-kmspat-")
    bad_name = ctx.unique_name("sim2real-behav-kmspat-")
    bad_arn = key_arn.replace(":key/", ":keys/", 1)
    assert bad_arn != key_arn, f"the key ARN has no ':key/' segment to alter: {key_arn!r}"

    def request(name: str, kms_arn: str) -> dict:
        # DISABLED: the schedule never invokes its target.
        return {
            "Name": name,
            "ScheduleExpression": "rate(1 day)",
            "State": "DISABLED",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "KmsKeyArn": kms_arn,
            "Target": {"Arn": queue_arn, "RoleArn": role_arn, "Input": "{}"},
        }

    _create_once_role_visible(sch, **request(good_name, key_arn))
    ctx.on_cleanup(_swallow_missing(lambda n=good_name: _drop_schedule(sch, n), "ResourceNotFoundException"))
    stored = sch.get_schedule(Name=good_name).get("KmsKeyArn")
    assert stored == key_arn, f"GetSchedule reports KmsKeyArn {stored!r}, expected the created key's ARN"

    # Registered first so a wrongly accepted create is still removed before the key goes.
    ctx.on_cleanup(_swallow_missing(lambda n=bad_name: _drop_schedule(sch, n), "ResourceNotFoundException"))
    code, message = _refusal(lambda: sch.create_schedule(**request(bad_name, bad_arn)))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{bad_arn}' at 'kmsKeyArn' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: "
        "arn:aws[a-z-]*:kms:[a-z0-9\\-]+:\\d{12}:(key|alias)\\/[0-9a-zA-Z-_]*",
    )
    assert (code, message) == expected, f"the ':keys/' ARN was refused with {code!r}: {message!r}"

    code, message = _refusal(lambda: sch.get_schedule(Name=bad_name))
    assert (code, message) == ("ResourceNotFoundException", f"Schedule {bad_name} does not exist."), (
        f"GetSchedule for the refused schedule answered {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
