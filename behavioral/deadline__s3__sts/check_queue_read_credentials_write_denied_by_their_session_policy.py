"""queue-read-credentials-write-denied-by-their-session-policy."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-read-credentials-write-denied-by-their-session-policy"
GROUP = "cross-service"
SERVICES = ["deadline", "s3", "sts"]

_TAG = {"sim2real": "deadline-read-session-scope"}
_PREFIX = "Jobs"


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


def _as(ctx, service: str, creds: dict):
    return ctx.client(service, creds={"aws_access_key_id": creds["accessKeyId"],
                                      "aws_secret_access_key": creds["secretAccessKey"],
                                      "aws_session_token": creds["sessionToken"]})


def _once_role_policy_applies(call):
    """Run an S3 call allowed by the role's inline policy, retrying while IAM propagates it."""
    pause = 1.5
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.7, 15.0)
    raise AssertionError("the role's S3 permission never applied")


def _refused(call) -> tuple[str, str]:
    """(code, message) of a refused call; a call that succeeds fails the check."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("read credentials wrote an object to the job attachments bucket")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """AssumeQueueRoleForRead vends a queue-role session that a session policy limits to reads:
    S3 refuses its PutObject as AccessDenied, while the user session of the same role may write.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/APIReference/API_AssumeQueueRoleForRead.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session
    """
    dl = ctx.client("deadline")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    s3 = ctx.client("s3")

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-xsvc-qrs-farm-"),
                             tags=_TAG)["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), f"CreateFarm farmId is {farm_id!r}"
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    farm_arn = f"arn:{partition}:deadline:{ctx.region}:{ctx.account}:farm/{farm_id}"

    bucket = ctx.unique_name("sim2real-xsvc-qrs-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-xsvc-qrs-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": ["credentials.deadline.amazonaws.com",
                                      "deadline.amazonaws.com"]},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                          "ArnEquals": {"aws:SourceArn": farm_arn}},
        }],
    })
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    want_role = f"arn:{partition}:iam::{ctx.account}:role/{role}"
    assert role_arn == want_role, f"CreateRole Arn is {role_arn!r}, expected {want_role!r}"
    iam.put_role_policy(RoleName=role, PolicyName="job-attachments", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
                       "Resource": f"arn:{partition}:s3:::{bucket}/{_PREFIX}/*"}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role,
                                                            PolicyName="job-attachments"),
                             "NoSuchEntity"))

    pause = 1.5
    queue_id = None
    for attempt in range(10):
        try:
            queue_id = dl.create_queue(
                farmId=farm_id, roleArn=role_arn, tags=_TAG,
                jobAttachmentSettings={"s3BucketName": bucket, "rootPrefix": _PREFIX},
                displayName=ctx.unique_name("sim2real-xsvc-qrs-q-"))["queueId"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # The new role's trust is refused until IAM has propagated it.
            if err["Code"] != "ValidationException" or not err.get("Message", "").startswith(
                    "Could not sts:AssumeRole ") or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.7, 15.0)
    # A queue writes its own log group, which outlives DeleteQueue; reap it after the queue.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/deadline/{farm_id}/{queue_id}"))
    ctx.on_cleanup(_teardown(lambda: _drop_queue(dl, farm_id, queue_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"queue-[0-9a-f]{32}", str(queue_id)), f"CreateQueue queueId is {queue_id!r}"
    session = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{queue_id}"

    # Positive control: the user session of the queue role writes under the job prefix.
    user = dl.assume_queue_role_for_user(farmId=farm_id, queueId=queue_id)["credentials"]
    user_s3 = _as(ctx, "s3", user)
    user_key, user_body = f"{_PREFIX}/from-user.txt", f"written by {queue_id}".encode()
    _once_role_policy_applies(lambda: user_s3.put_object(Bucket=bucket, Key=user_key,
                                                         Body=user_body))
    stored = s3.get_object(Bucket=bucket, Key=user_key)["Body"].read()
    assert stored == user_body, f"the user session stored {stored!r}, expected {user_body!r}"

    read = dl.assume_queue_role_for_read(farmId=farm_id, queueId=queue_id)["credentials"]
    who = _as(ctx, "sts", read).get_caller_identity()["Arn"]
    assert who == session, f"read credentials resolve to {who!r}, expected {session!r}"

    read_s3 = _as(ctx, "s3", read)
    fetched = _once_role_policy_applies(
        lambda: read_s3.get_object(Bucket=bucket, Key=user_key))["Body"].read()
    assert fetched == user_body, f"the read session fetched {fetched!r}, expected {user_body!r}"

    read_key = f"{_PREFIX}/from-read.txt"
    got = _refused(lambda: read_s3.put_object(Bucket=bucket, Key=read_key, Body=b"refused"))
    want = ("AccessDenied",
            f"User: {session} is not authorized to perform: s3:PutObject on resource:"
            f" \"arn:{partition}:s3:::{bucket}/{read_key}\" because no session policy allows"
            f" the s3:PutObject action")
    assert got == want, f"PutObject with read credentials answered {got!r}, expected {want!r}"

    try:
        s3.head_object(Bucket=bucket, Key=read_key)
        absent = "present"
    except ClientError as exc:
        absent = exc.response["Error"]["Code"]
    assert absent == "404", f"HeadObject on the refused key answered {absent!r}, expected '404'"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
