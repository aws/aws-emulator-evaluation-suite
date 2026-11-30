"""resource-data-sync-bare-kms-key-id-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-data-sync-bare-kms-key-id-rejected"
GROUP = "validation"
SERVICES = ["ssm"]


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _retire_keys(queue: list) -> None:
    """Retire the queued keys, newest first, as run()'s first-registered and so last teardown.

    The first failure stops the rest, leaving their keys enabled.
    """
    while queue:
        queue.pop()()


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


def _sync_names(ssm) -> dict:
    """Every S3-destination sync in the Region, by name."""
    found = {}
    token = None
    while True:
        kwargs = {"NextToken": token} if token else {}
        page = ssm.list_resource_data_sync(**kwargs)
        for item in page.get("ResourceDataSyncItems", []):
            found[item["SyncName"]] = item
        token = page.get("NextToken")
        if not token:
            return found


def _drop_sync(ctx, ssm, name: str) -> None:
    """Delete the sync, then wait until it no longer lists, so its key outlives it."""
    try:
        ssm.delete_resource_data_sync(SyncName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceDataSyncNotFoundException":
            raise
    deadline = time.monotonic() + max(10.0, min(120.0, (ctx.time_left() or 150.0) - 30.0))
    while name in _sync_names(ssm) and time.monotonic() < deadline:
        time.sleep(2)
    if name in _sync_names(ssm):
        raise AssertionError(f"sync {name!r} is still listed after its delete")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Remove whatever the sync wrote, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A sync whose S3 destination names its KMS key by bare key id is refused as not matching
    `arn:.*` and is never stored, while the same request naming the key by ARN is accepted.
    """
    _FAILED_TEARDOWNS.clear()
    key_retirements: list = []
    _on_cleanup(ctx, lambda: _retire_keys(key_retirements))
    ssm = ctx.client("ssm")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    account, region = ctx.account, ctx.region

    bucket = ctx.unique_name("sim2real-behav-rds-")
    create = {"Bucket": bucket}
    if region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**create)
    _on_cleanup(ctx, _teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    sync_arns = f"arn:aws:ssm:*:{account}:resource-data-sync/*"
    key_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AccountAdministers",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "SyncWritesDataKeys",
                "Effect": "Allow",
                "Principal": {"Service": "ssm.amazonaws.com"},
                "Action": "kms:GenerateDataKey",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": account},
                    "ArnLike": {"aws:SourceArn": sync_arns},
                },
            },
        ],
    }
    key = kms.create_key(
        Description="sim2real resource data sync destination key",
        Policy=json.dumps(key_policy),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    # Registered before any sync exists, so it runs after every sync is gone.
    key_retirements.append(lambda k=key_id: _schedule_key_deletion(kms, KeyId=k, PendingWindowInDays=7))

    bucket_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "SyncDelivers",
                "Effect": "Allow",
                "Principal": {"Service": "ssm.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{bucket}/*/accountid={account}/*",
                "Condition": {
                    "StringEquals": {
                        "s3:x-amz-acl": "bucket-owner-full-control",
                        "aws:SourceAccount": account,
                        "s3:x-amz-server-side-encryption": "aws:kms",
                        "s3:x-amz-server-side-encryption-aws-kms-key-id": key_arn,
                    },
                    "ArnLike": {"aws:SourceArn": sync_arns},
                },
            }
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(bucket_policy))

    def destination(kms_value: str) -> dict:
        return {
            "BucketName": bucket,
            "Prefix": "inventory",
            "SyncFormat": "JsonSerDe",
            "Region": region,
            "AWSKMSKeyARN": kms_value,
        }

    refused_name = ctx.unique_name("sim2real-behav-rds-bare-")
    try:
        accepted = ssm.create_resource_data_sync(
            SyncName=refused_name, S3Destination=destination(key_id)
        )
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        _on_cleanup(ctx, lambda n=refused_name: _drop_sync(ctx, ssm, n))
        raise AssertionError(f"a bare key id as AWSKMSKeyARN was accepted: {accepted!r}")
    assert code == "ValidationException", f"bare key id refusal code was {code!r}"
    head = "1 validation error detected: Value '"
    tail = (
        "' at 's3Destination.aWSKMSKeyARN' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: arn:.*"
    )
    assert message.startswith(head) and message.endswith(tail), (
        f"bare key id refusal message {message!r} does not name the member and its arn:.* pattern"
    )
    assert message[len(head) : -len(tail)] == key_id, (
        "bare key id refusal message does not quote the key id that was sent"
    )

    good_name = ctx.unique_name("sim2real-behav-rds-arn-")
    ssm.create_resource_data_sync(SyncName=good_name, S3Destination=destination(key_arn))
    _on_cleanup(ctx, lambda n=good_name: _drop_sync(ctx, ssm, n))

    deadline = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 150.0) - 90.0))
    listed = _sync_names(ssm)
    while good_name not in listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _sync_names(ssm)
    assert refused_name not in listed, (
        f"the refused sync {refused_name!r} is listed: {listed.get(refused_name)!r}"
    )
    assert good_name in listed, f"the accepted sync {good_name!r} never listed"
    stored = listed[good_name]["S3Destination"]
    assert stored.get("AWSKMSKeyARN") == key_arn, (
        f"stored key is {stored.get('AWSKMSKeyARN')!r}, expected the key ARN that was sent"
    )
    assert (stored.get("BucketName"), stored.get("Region")) == (bucket, region), (
        f"stored destination is {stored!r}, expected the check's bucket in {region!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
