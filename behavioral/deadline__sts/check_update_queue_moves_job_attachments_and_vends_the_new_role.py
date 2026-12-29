"""update-queue-moves-job-attachments-and-vends-the-new-role."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-queue-moves-job-attachments-and-vends-the-new-role"
GROUP = "cross-service"
SERVICES = ["deadline", "sts"]

_TAG = {"sim2real": "deadline-queue-role-move"}
_PRINCIPALS = ["credentials.deadline.amazonaws.com", "deadline.amazonaws.com"]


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


def _farm_trust(account: str, farm_arn: str) -> str:
    """Trust for Deadline Cloud acting for one farm of this account."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": _PRINCIPALS},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": account},
                          "ArnEquals": {"aws:SourceArn": farm_arn}},
        }],
    })


def _new_role(ctx, iam, account: str, farm_arn: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-qmv-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_farm_trust(account, farm_arn),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


def _accept_role(call):
    """Run a queue call naming a new role, retrying while the role's trust is not yet visible."""
    pause = 1.5
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            # A role created moments ago reads as untrusted until IAM propagates it.
            if err["Code"] != "ValidationException" or not err.get("Message", "").startswith(
                    "Could not sts:AssumeRole ") or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.7, 15.0)
    raise AssertionError("the queue call never accepted the role")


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


def _caller_arn(ctx, creds: dict) -> str:
    """The ARN STS reports for a set of Deadline Cloud credentials."""
    sts = ctx.client("sts", creds={"aws_access_key_id": creds["accessKeyId"],
                                   "aws_secret_access_key": creds["secretAccessKey"],
                                   "aws_session_token": creds["sessionToken"]})
    return sts.get_caller_identity()["Arn"]


def _vended_until(ctx, fetch, want: str) -> str:
    """Fetch credentials and resolve them until STS names ``want``; return the last ARN seen."""
    seen = ""
    for _ in range(10):
        seen = _caller_arn(ctx, fetch()["credentials"])
        if seen == want:
            return seen
        time.sleep(2)
    return seen


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateQueue stores new job attachment settings with a new queue role, and from then on the
    queue's user and read credentials are STS sessions of the new role named after the queue.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/APIReference/API_UpdateQueue.html
    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/developerguide/security-iam-service-roles.html
    """
    dl = ctx.client("deadline")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    s3 = ctx.client("s3")

    farm = dl.create_farm(displayName=ctx.unique_name("sim2real-xsvc-qmv-farm-"), tags=_TAG)
    farm_id = farm["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), f"CreateFarm farmId is {farm_id!r}"
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    farm_arn = f"arn:{partition}:deadline:{ctx.region}:{ctx.account}:farm/{farm_id}"

    bucket = ctx.unique_name("sim2real-xsvc-qmv-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))

    first_name, first_arn = _new_role(ctx, iam, ctx.account, farm_arn)
    second_name, second_arn = _new_role(ctx, iam, ctx.account, farm_arn)
    for name, arn in ((first_name, first_arn), (second_name, second_arn)):
        want = f"arn:{partition}:iam::{ctx.account}:role/{name}"
        assert arn == want, f"CreateRole Arn is {arn!r}, expected {want!r}"

    first_jas = {"s3BucketName": bucket, "rootPrefix": "Jobs/first"}
    queue_id = _accept_role(lambda: dl.create_queue(
        farmId=farm_id, roleArn=first_arn, jobAttachmentSettings=first_jas, tags=_TAG,
        displayName=ctx.unique_name("sim2real-xsvc-qmv-q-")))["queueId"]
    # A queue writes its own log group, which outlives DeleteQueue; reap it after the queue.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/deadline/{farm_id}/{queue_id}"))
    ctx.on_cleanup(_teardown(lambda: _drop_queue(dl, farm_id, queue_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"queue-[0-9a-f]{32}", queue_id), f"CreateQueue queueId is {queue_id!r}"

    def session(role: str) -> str:
        return f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{queue_id}"

    def user() -> dict:
        return dl.assume_queue_role_for_user(farmId=farm_id, queueId=queue_id)

    def read() -> dict:
        return dl.assume_queue_role_for_read(farmId=farm_id, queueId=queue_id)

    before = _vended_until(ctx, user, session(first_name))
    assert before == session(first_name), (
        f"user credentials before the update resolve to {before!r}, expected {session(first_name)!r}")

    second_jas = {"s3BucketName": bucket, "rootPrefix": "Jobs/second"}
    _accept_role(lambda: dl.update_queue(farmId=farm_id, queueId=queue_id, roleArn=second_arn,
                                         jobAttachmentSettings=second_jas))

    queue = dl.get_queue(farmId=farm_id, queueId=queue_id)
    assert queue.get("roleArn") == second_arn, (
        f"GetQueue roleArn after the update is {queue.get('roleArn')!r}, expected {second_arn!r}")
    assert queue.get("jobAttachmentSettings") == second_jas, (
        f"GetQueue jobAttachmentSettings is {queue.get('jobAttachmentSettings')!r}, "
        f"expected {second_jas!r}")

    after_user = _vended_until(ctx, user, session(second_name))
    assert after_user == session(second_name), (
        f"user credentials after the update resolve to {after_user!r}, "
        f"expected {session(second_name)!r}")
    after_read = _vended_until(ctx, read, session(second_name))
    assert after_read == session(second_name), (
        f"read credentials after the update resolve to {after_read!r}, "
        f"expected {session(second_name)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
