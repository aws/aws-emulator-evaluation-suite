"""get-schedule-caller-without-kms-decrypt-rejected-until-granted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-schedule-caller-without-kms-decrypt-rejected-until-granted"
GROUP = "kms-encryption"
SERVICES = ["iam", "kms", "scheduler"]

_TRIES = 10
# Codes a just-created role or session answers with until IAM has propagated it.
_PROPAGATING = ("AccessDenied", "AccessDeniedException", "UnrecognizedClientException",
                "ValidationException")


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


def _retry_while_propagating(call):
    """Run ``call`` until IAM has propagated the roles it depends on, at most ``_TRIES`` times."""
    for attempt in range(_TRIES):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATING or attempt == _TRIES - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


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


def _role(ctx, iam, prefix: str, principal: dict, statements: list) -> tuple[str, str]:
    """A tagged role trusting ``principal`` with one inline policy; both are deleted in cleanup."""
    name = ctx.unique_name(prefix)
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return name, arn


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A caller allowed GenerateDataKey but not kms:Decrypt can create a schedule under its key, yet
    GetSchedule refuses it until kms:Decrypt is granted, as the stored data key must be decrypted.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/encryption-rest.html
    """
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    sqs = ctx.client("sqs")
    sts = ctx.client("sts")
    sch = ctx.client("scheduler")

    key = kms.create_key(Description=ctx.unique_name("sim2real-xsvc-readkey-"),
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    # Registered first so it runs last, once every schedule using the key is gone.
    ctx.on_cleanup(lambda kid=key["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7))
    key_arn = key["Arn"]
    partition = key_arn.split(":")[1]

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-readkey-q-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    _, exec_arn = _role(ctx, iam, "sim2real-xsvc-readkey-exec-",
                        {"Service": "scheduler.amazonaws.com"},
                        [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
                         {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arn}])

    plain = ctx.unique_name("sim2real-xsvc-readkey-plain-")
    sealed = ctx.unique_name("sim2real-xsvc-readkey-sealed-")
    schedule_arns = [f"arn:{partition}:scheduler:{ctx.region}:{ctx.account}:schedule/default/{n}"
                     for n in (plain, sealed)]
    without_decrypt = [
        {"Effect": "Allow", "Action": ["scheduler:CreateSchedule", "scheduler:GetSchedule"],
         "Resource": schedule_arns},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": exec_arn},
        {"Effect": "Allow", "Action": ["kms:DescribeKey", "kms:GenerateDataKey"], "Resource": key_arn},
    ]
    author_name, author_arn = _role(ctx, iam, "sim2real-xsvc-readkey-author-",
                                    {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                                    without_decrypt)
    issued = _retry_while_propagating(
        lambda: sts.assume_role(RoleArn=author_arn, RoleSessionName="schedule-author")["Credentials"])
    author = ctx.client("scheduler", creds={
        "aws_access_key_id": issued["AccessKeyId"],
        "aws_secret_access_key": issued["SecretAccessKey"],
        "aws_session_token": issued["SessionToken"],
    })

    payload = ctx.unique_name("sealed-input-")
    shape = {"ScheduleExpression": "rate(7 days)", "State": "DISABLED",
             "FlexibleTimeWindow": {"Mode": "OFF"},
             "Target": {"Arn": queue_arn, "RoleArn": exec_arn, "Input": payload}}

    # Control: the same caller creates and reads a schedule under the AWS owned key.
    _retry_while_propagating(lambda: author.create_schedule(Name=plain, **shape))
    ctx.on_cleanup(lambda: _drop_schedule(sch, plain))
    plain_read = author.get_schedule(Name=plain)
    assert plain_read["Target"]["Input"] == payload and "KmsKeyArn" not in plain_read, (
        f"the control schedule read back Input {plain_read['Target'].get('Input')!r} "
        f"with KmsKeyArn present={'KmsKeyArn' in plain_read}"
    )

    author.create_schedule(Name=sealed, KmsKeyArn=key_arn, **shape)
    ctx.on_cleanup(lambda: _drop_schedule(sch, sealed))

    refused = _refusal(lambda: author.get_schedule(Name=sealed))
    expected = ("ValidationException",
                f"Unable to access the KMS key {key_arn}. Check that the key exists, and that the "
                "IAM principal you use to call EventBridge Scheduler has permission to access the "
                "key, then try again.")
    assert refused == expected, f"GetSchedule without kms:Decrypt answered {refused!r}"

    # The refused read left the schedule as written: a principal that may decrypt reads it whole.
    stored = sch.get_schedule(Name=sealed)
    assert stored.get("KmsKeyArn") == key_arn and stored["Target"]["Input"] == payload, (
        f"the sealed schedule reads KmsKeyArn match={stored.get('KmsKeyArn') == key_arn}, "
        f"Input {stored['Target'].get('Input')!r}"
    )

    iam.put_role_policy(
        RoleName=author_name, PolicyName="inline",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": without_decrypt + [
            {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arn}]}),
    )
    granted = None
    for attempt in range(_TRIES):
        try:
            granted = author.get_schedule(Name=sealed)
            break
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if seen != expected or attempt == _TRIES - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert granted["Target"]["Input"] == payload and granted.get("KmsKeyArn") == key_arn, (
        f"after kms:Decrypt was granted GetSchedule returned Input {granted['Target'].get('Input')!r}, "
        f"KmsKeyArn match={granted.get('KmsKeyArn') == key_arn}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
