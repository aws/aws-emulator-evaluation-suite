"""update-queue-to-a-role-untrusted-by-the-credentials-principal-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-queue-to-a-role-untrusted-by-the-credentials-principal-rejected"
GROUP = "cross-service"
SERVICES = ["deadline", "sts"]

_TAG = {"sim2real": "deadline-queue-untrusted-role"}
_VENDING = "credentials.deadline.amazonaws.com"
_SERVICE = "deadline.amazonaws.com"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out.
    """
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _trust_for(principals: list[str], account: str, farm_arn: str) -> str:
    """A trust policy for the named Deadline Cloud principals, scoped to one farm."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": principals},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": account},
                          "ArnEquals": {"aws:SourceArn": farm_arn}},
        }],
    })


def _untrusted_text(role_arn: str) -> str:
    return (f"Could not sts:AssumeRole {role_arn}. Please check its trust policy to verify that"
            f" it allows sts:AssumeRole by {_VENDING}")


def _refusal(call) -> tuple[str, str]:
    """(code, message) of a refused call; a call that succeeds fails the check."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("UpdateQueue accepted a role the credentials principal cannot assume")


def _until_accepted(call, role_arn: str):
    """Repeat a call while it is refused only because the role's trust has not propagated."""
    pause = 1.5
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message", "")) != ("ValidationException",
                                                         _untrusted_text(role_arn)) or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.7, 15.0)
    raise AssertionError("the call never accepted the role")


def _drop_queue(dl, farm_id: str, queue_id: str) -> None:
    """DeleteQueue, then read GetQueue until it reports the queue missing."""
    dl.delete_queue(farmId=farm_id, queueId=queue_id)
    for _ in range(20):
        try:
            dl.get_queue(farmId=farm_id, queueId=queue_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("queue still readable 40 s after DeleteQueue")


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _user_session(ctx, dl, farm_id: str, queue_id: str, want: str) -> str:
    """Resolve AssumeQueueRoleForUser credentials through STS until they name ``want``."""
    seen = ""
    for _ in range(10):
        creds = dl.assume_queue_role_for_user(farmId=farm_id, queueId=queue_id)["credentials"]
        sts = ctx.client("sts", creds={"aws_access_key_id": creds["accessKeyId"],
                                       "aws_secret_access_key": creds["secretAccessKey"],
                                       "aws_session_token": creds["sessionToken"]})
        seen = sts.get_caller_identity()["Arn"]
        if seen == want:
            break
        time.sleep(2)
    return seen


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateQueue refuses a role whose trust omits credentials.deadline.amazonaws.com with a
    ValidationException, applies nothing from the request, and accepts it once the trust names it.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/developerguide/security-iam-service-roles.html
    """
    dl = ctx.client("deadline")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    s3 = ctx.client("s3")

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-xsvc-qut-farm-"),
                             tags=_TAG)["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), f"CreateFarm farmId is {farm_id!r}"
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    farm_arn = f"arn:{partition}:deadline:{ctx.region}:{ctx.account}:farm/{farm_id}"

    bucket = ctx.unique_name("sim2real-xsvc-qut-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))

    trusted = ctx.unique_name("sim2real-xsvc-qut-ok-")
    trusted_arn = iam.create_role(
        RoleName=trusted, AssumeRolePolicyDocument=_trust_for([_VENDING, _SERVICE], ctx.account,
                                                              farm_arn),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=trusted), "NoSuchEntity"))

    narrow = ctx.unique_name("sim2real-xsvc-qut-no-")
    narrow_arn = iam.create_role(
        RoleName=narrow, AssumeRolePolicyDocument=_trust_for([_SERVICE], ctx.account, farm_arn),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=narrow), "NoSuchEntity"))
    for name, arn in ((trusted, trusted_arn), (narrow, narrow_arn)):
        want = f"arn:{partition}:iam::{ctx.account}:role/{name}"
        assert arn == want, f"CreateRole Arn is {arn!r}, expected {want!r}"

    kept = {"s3BucketName": bucket, "rootPrefix": "Jobs/kept"}
    queue_id = _until_accepted(lambda: dl.create_queue(
        farmId=farm_id, roleArn=trusted_arn, jobAttachmentSettings=kept, tags=_TAG,
        displayName=ctx.unique_name("sim2real-xsvc-qut-q-")), trusted_arn)["queueId"]
    # A queue writes its own log group, which outlives DeleteQueue; reap it after the queue.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/deadline/{farm_id}/{queue_id}"))
    ctx.on_cleanup(_teardown(lambda: _drop_queue(dl, farm_id, queue_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"queue-[0-9a-f]{32}", queue_id), f"CreateQueue queueId is {queue_id!r}"

    def session(role: str) -> str:
        return f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{queue_id}"

    # Positive control: the queue vends sessions of its trusted role.
    seen = _user_session(ctx, dl, farm_id, queue_id, session(trusted))
    assert seen == session(trusted), f"user credentials resolve to {seen!r}, expected the queue role"

    moved = {"s3BucketName": bucket, "rootPrefix": "Jobs/moved"}

    def move() -> dict:
        return dl.update_queue(farmId=farm_id, queueId=queue_id, roleArn=narrow_arn,
                               jobAttachmentSettings=moved)

    got = _refusal(move)
    untrusted = (f"Could not sts:AssumeRole {narrow_arn}. Please check its trust policy to verify"
                 f" that it allows sts:AssumeRole by {_VENDING}")
    assert got == ("ValidationException", untrusted), (
        f"UpdateQueue to the untrusted role answered {got!r}")

    queue = dl.get_queue(farmId=farm_id, queueId=queue_id)
    assert queue.get("roleArn") == trusted_arn, (
        f"refused update changed roleArn to {queue.get('roleArn')!r}")
    assert queue.get("jobAttachmentSettings") == kept, (
        f"refused update changed jobAttachmentSettings to {queue.get('jobAttachmentSettings')!r}")
    seen = _user_session(ctx, dl, farm_id, queue_id, session(trusted))
    assert seen == session(trusted), f"after the refusal user credentials resolve to {seen!r}"

    iam.update_assume_role_policy(
        RoleName=narrow, PolicyDocument=_trust_for([_VENDING, _SERVICE], ctx.account, farm_arn))
    _until_accepted(move, narrow_arn)

    queue = dl.get_queue(farmId=farm_id, queueId=queue_id)
    assert queue.get("roleArn") == narrow_arn, (
        f"accepted update left roleArn at {queue.get('roleArn')!r}")
    assert queue.get("jobAttachmentSettings") == moved, (
        f"accepted update left jobAttachmentSettings at {queue.get('jobAttachmentSettings')!r}")
    seen = _user_session(ctx, dl, farm_id, queue_id, session(narrow))
    assert seen == session(narrow), f"after the accepted update user credentials resolve to {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
