"""object-tags-none-override-copies-objects-without-their-tags."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-tags-none-override-copies-objects-without-their-tags"
GROUP = "data-transfer"
SERVICES = ["datasync", "s3"]

_KEY = "ledger.csv"
_BODY = b"id,amount\n1,42\n2,7\n"
_SOURCE_TAGS = {"tier": "gold", "owner": "ledger-team"}
_DONE = {"SUCCESS", "ERROR"}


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


def _deadline(ctx, want_s: float) -> float:
    left = ctx.time_left()
    cap = want_s if left is None else max(5.0, min(want_s, left - 45.0))
    return time.monotonic() + cap


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _settle_execution(ds, arn: str, budget_s: float = 240.0) -> None:
    """Stop an execution that is still running and wait until it is SUCCESS or ERROR."""
    end = time.monotonic() + budget_s
    status = ds.describe_task_execution(TaskExecutionArn=arn)["Status"]
    if status not in _DONE:
        try:
            ds.cancel_task_execution(TaskExecutionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise
    while status not in _DONE:
        if time.monotonic() > end:
            raise AssertionError(f"execution still {status!r} after {budget_s}s; its task stays")
        time.sleep(2)
        status = ds.describe_task_execution(TaskExecutionArn=arn)["Status"]


def _s3_location(ds, bucket_arn: str, role_arn: str, subdir: str) -> str:
    """Create an S3 location, retrying while the new role is not yet assumable by DataSync."""
    delay = 2.0
    attempt = 0
    while True:
        attempt += 1
        try:
            return ds.create_location_s3(
                S3BucketArn=bucket_arn,
                Subdirectory=subdir,
                S3Config={"BucketAccessRoleArn": role_arn},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["LocationArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt >= 10:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _tag_map(s3, bucket: str, key: str) -> dict:
    return {t["Key"]: t["Value"] for t in s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]}


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A transfer with ObjectTags left at PRESERVE copies an S3 object's tags to the destination,
    while an execution overridden to ObjectTags NONE delivers the same object with no tags at all.

    Reference: https://docs.aws.amazon.com/datasync/latest/apireference/API_Options.html
    """
    ds = ctx.client("datasync")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-xsvc-dstag-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-xsvc-dstag-role-")
    policy = "ledger-bucket-transfer"
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "datasync.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role, policy), "NoSuchEntity"))
    bucket_arn = f"arn:aws:s3:::{bucket}"
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketMultipartUploads"],
             "Resource": bucket_arn},
            {"Effect": "Allow",
             "Action": ["s3:GetObject", "s3:GetObjectTagging", "s3:PutObject",
                        "s3:PutObjectTagging", "s3:DeleteObject", "s3:AbortMultipartUpload",
                        "s3:ListMultipartUploadParts"],
             "Resource": f"{bucket_arn}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(access))

    s3.put_object(
        Bucket=bucket, Key=f"inbound/{_KEY}", Body=_BODY,
        Tagging="&".join(f"{k}={v}" for k, v in _SOURCE_TAGS.items()),
    )
    source_tags = _tag_map(s3, bucket, f"inbound/{_KEY}")
    assert source_tags == _SOURCE_TAGS, f"the source object reads back tags {source_tags!r}"

    # DataSync tests bucket access as the role at create time; a new role takes seconds to
    # become assumable, which no API reports, so the create is retried with a bound.
    locations = {}
    for subdir in ("/inbound/", "/kept/", "/bare/"):
        arn = _s3_location(ds, bucket_arn, role_arn, subdir)
        ctx.on_cleanup(lambda a=arn: ds.delete_location(LocationArn=a))
        locations[subdir] = arn

    task_arns = {}
    for dest in ("/kept/", "/bare/"):
        arn = ds.create_task(
            SourceLocationArn=locations["/inbound/"],
            DestinationLocationArn=locations[dest],
            Name=ctx.unique_name("sim2real-xsvc-dstag-task-"),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["TaskArn"]
        ctx.on_cleanup(lambda a=arn: ds.delete_task(TaskArn=a))
        task_arns[dest] = arn

    kept_exec = ds.start_task_execution(TaskArn=task_arns["/kept/"])["TaskExecutionArn"]
    ctx.on_cleanup(lambda a=kept_exec: _settle_execution(ds, a))
    bare_exec = ds.start_task_execution(
        TaskArn=task_arns["/bare/"], OverrideOptions={"ObjectTags": "NONE"}
    )["TaskExecutionArn"]
    ctx.on_cleanup(lambda a=bare_exec: _settle_execution(ds, a))

    end = _deadline(ctx, 600.0)
    final = {}
    while len(final) < 2:
        for arn in (kept_exec, bare_exec):
            if arn not in final:
                desc = ds.describe_task_execution(TaskExecutionArn=arn)
                if desc["Status"] in _DONE:
                    final[arn] = desc
        if len(final) < 2:
            assert time.monotonic() < end, "a task execution did not finish within the budget"
            time.sleep(2)

    for name, arn in (("PRESERVE", kept_exec), ("NONE", bare_exec)):
        desc = final[arn]
        assert desc["Status"] == "SUCCESS", (
            f"the {name} execution ended {desc['Status']!r} with result {desc.get('Result')!r}"
        )
        assert desc.get("FilesTransferred") == 1, (
            f"the {name} execution reports {desc.get('FilesTransferred')!r} files transferred"
        )
    assert final[bare_exec]["Options"]["ObjectTags"] == "NONE", (
        f"the overridden execution ran with ObjectTags {final[bare_exec]['Options']['ObjectTags']!r}"
    )
    assert final[kept_exec]["Options"]["ObjectTags"] == "PRESERVE", (
        f"the default execution ran with ObjectTags {final[kept_exec]['Options']['ObjectTags']!r}"
    )

    for dest in ("kept", "bare"):
        body = s3.get_object(Bucket=bucket, Key=f"{dest}/{_KEY}")["Body"].read()
        assert body == _BODY, f"{dest}/{_KEY} holds {body!r}, not the source bytes"

    kept_tags = _tag_map(s3, bucket, f"kept/{_KEY}")
    assert kept_tags == _SOURCE_TAGS, (
        f"with ObjectTags PRESERVE the copy carries tags {kept_tags!r}, expected {_SOURCE_TAGS!r}"
    )
    bare_tags = _tag_map(s3, bucket, f"bare/{_KEY}")
    assert bare_tags == {}, f"with ObjectTags NONE the copy still carries tags {bare_tags!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
