"""universal-target-arn-with-region-field-rejected-while-regionless-form-accepted."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "universal-target-arn-with-region-field-rejected-while-regionless-form-accepted"
GROUP = "universal-target"
SERVICES = ["scheduler", "sqs"]

_REGIONLESS = "arn:aws:scheduler:::aws-sdk:sqs:sendMessage"
_LABEL = {"Key": "sim2real", "Value": CHECK}
_FAR = "at(2039-06-01T12:00:00)"


def _teardown(undo, *not_found):
    """Run ``undo()``; swallow only the resource's own not-found codes, re-raise anything else."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """The ``(code, message)`` pair ``fn`` is refused with; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _role(ctx, iam, queue_arn):
    """An execution role for this account's schedules that may send to one queue."""
    name = ctx.unique_name("sim2real-utarn-")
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
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_LABEL]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"), "NoSuchEntity"))
    return arn


def _create_soon(ctx, sch, name, target):
    """CreateSchedule firing once 70 s out, retrying only while IAM has not yet made the new role
    assumable."""
    pause = 2.0
    for attempt in range(10):
        fire_at = datetime.now(timezone.utc) + timedelta(seconds=70)
        try:
            sch.create_schedule(
                Name=name, ScheduleExpression=f"at({fire_at.strftime('%Y-%m-%dT%H:%M:%S')})",
                FlexibleTimeWindow={"Mode": "OFF"}, Target=target,
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err["Message"].lower() or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 10.0)
            continue
        ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))
        return


def _names(sch, prefix):
    found = set()
    for page in sch.get_paginator("list_schedules").paginate(NamePrefix=prefix):
        found.update(s["Name"] for s in page["Schedules"])
    return found


# timing:real-time — schedule: 70 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
    "concern:eventing", "dp:api", "plane:control", "plane:data", "timing:real-time",
)
def run(ctx) -> None:
    """A universal target ARN leaves its region and account fields empty: the same ARN with the
    Region filled in is read as a scheduler resource and refused, while the empty-field form is kept
    and, when it fires, sends its message to the queue.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-universal.html
    """
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-utarn-"), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"
    ))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    role_arn = _role(ctx, iam, queue_arn)
    request = json.dumps({"QueueUrl": url, "MessageBody": "regionless-form"})

    prefix = ctx.unique_name("sim2real-utarn-")
    kept, refused = f"{prefix}-plain", f"{prefix}-regional"
    _create_soon(ctx, sch, kept, {"Arn": _REGIONLESS, "RoleArn": role_arn, "Input": request})
    read = sch.get_schedule(Name=kept)["Target"]["Arn"]
    assert read == _REGIONLESS, f"the accepted universal target reads back as {read!r}"

    regional = f"arn:aws:scheduler:{ctx.region}::aws-sdk:sqs:sendMessage"
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=refused), "ResourceNotFoundException"))
    got = _refused(lambda: sch.create_schedule(
        Name=refused, ScheduleExpression=_FAR, FlexibleTimeWindow={"Mode": "OFF"},
        Target={"Arn": regional, "RoleArn": role_arn, "Input": request},
    ))
    assert got == ("ValidationException", "scheduler is not a supported service for a target."), (
        f"a universal target ARN carrying the Region was answered with {got!r}"
    )

    present = _names(sch, prefix)
    assert present == {kept}, f"schedules under the check's prefix are {sorted(present)!r}"

    budget = min(300.0, (ctx.time_left() or 600.0) - 60.0)
    deadline = time.monotonic() + budget
    bodies = []
    while not bodies:
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted schedule's message had not reached the queue within {budget:.0f}s")
        got_msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=20)
        bodies = [m["Body"] for m in got_msgs.get("Messages", [])]
    assert bodies == ["regionless-form"], f"the queue received bodies {bodies!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
