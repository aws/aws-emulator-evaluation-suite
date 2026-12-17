"""start-thing-registration-task-missing-required-member-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-thing-registration-task-missing-required-member-rejected"
GROUP = "bulk-provisioning"
SERVICES = ["iot"]

# What StartThingRegistrationTask answers while a fresh role's trust and grants propagate.
_PROPAGATING = (
    "Cannot assume provided role",
    "S3 file not accessible using provided role: InvalidAccessKeyId",
)

_TERMINAL = ("Completed", "Failed", "Cancelled")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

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
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait_terminal(iot, task_id: str, budget_s: float) -> dict:
    """Poll DescribeThingRegistrationTask until the task reaches a terminal status."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = iot.describe_thing_registration_task(taskId=task_id)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"task still {desc['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartThingRegistrationTask without its template, bucket, key or role is refused and registers
    nothing; with all four it runs to Completed and registers the listed thing.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/bulk-provisioning.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    iot = ctx.client("iot")
    raw_iot = ctx.client("iot", config=Config(parameter_validation=False))

    bucket = ctx.unique_name("sim2real-iotreg-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region CreateBucket refuses an explicit LocationConstraint in.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    thing = ctx.unique_name("sim2real-iotreg-dev-")
    key = "devices/batch.jsonl"
    s3.put_object(Bucket=bucket, Key=key, Body=(json.dumps({"DeviceName": thing}) + "\n").encode())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    role_name = ctx.unique_name("sim2real-iotreg-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/{key}"},
            {"Effect": "Allow",
             "Action": ["iot:CreateThing", "iot:DescribeThing", "iot:UpdateThing",
                        "iot:RegisterThing", "iot:ListThingGroupsForThing",
                        "iot:UpdateThingGroupsForThing", "iot:ListThingPrincipals"],
             "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="registration",
                        PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="registration"), "NoSuchEntity"))

    template = json.dumps({
        "Parameters": {"DeviceName": {"Type": "String"}},
        "Resources": {"device": {"Type": "AWS::IoT::Thing",
                                 "Properties": {"ThingName": {"Ref": "DeviceName"}}}},
    })
    full = {"templateBody": template, "inputFileBucket": bucket, "inputFileKey": key,
            "roleArn": role_arn}

    for member in ("templateBody", "inputFileBucket", "inputFileKey", "roleArn"):
        partial = {k: v for k, v in full.items() if k != member}
        got = _refusal(lambda p=partial: raw_iot.start_thing_registration_task(**p))
        if member == "roleArn":
            want = ("InvalidRequestException", "RoleArn is not a valid ARN.")
        else:
            want = ("InvalidRequestException",
                    f"1 validation error detected: Value null at '{member}' failed to satisfy "
                    "constraint: Member must not be null")
        assert got == want, f"omitting {member}: expected {want!r}, got {got!r}"

    absent = _refusal(lambda: iot.describe_thing(thingName=thing))
    want_absent = ("ResourceNotFoundException", f"Thing {ctx.account}:{thing} not found.")
    assert absent == want_absent, (
        f"after the refused starts DescribeThing answered {absent!r}, expected {want_absent!r}")

    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))
    for attempt in range(10):
        try:
            task_id = iot.start_thing_registration_task(**full)["taskId"]
            break
        except ClientError as exc:
            # A fresh role may not be assumable by iot.amazonaws.com until IAM propagates it.
            if exc.response["Error"]["Message"] not in _PROPAGATING:
                raise
            time.sleep(min(2 ** attempt, 10))
    else:
        raise AssertionError("the role never became assumable by iot.amazonaws.com in 10 attempts")

    desc = _wait_terminal(iot, task_id, 240)
    counts = (desc["status"], desc.get("successCount"), desc.get("failureCount"))
    assert counts == ("Completed", 1, 0), (
        f"the complete task ended as (status, successCount, failureCount) {counts!r}, "
        "expected ('Completed', 1, 0)")
    described = iot.describe_thing(thingName=thing)
    assert described["thingName"] == thing, (
        f"DescribeThing of the registered device returned thingName {described['thingName']!r}")
    completed = [t for page in iot.get_paginator("list_thing_registration_tasks").paginate(
        status="Completed") for t in page["taskIds"]]
    assert task_id in completed, (
        f"the completed task is missing from ListThingRegistrationTasks(Completed): "
        f"{len(completed)} ids listed")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
