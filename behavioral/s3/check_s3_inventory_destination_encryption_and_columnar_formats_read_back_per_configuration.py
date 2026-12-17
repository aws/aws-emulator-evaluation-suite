"""s3-inventory-destination-encryption-and-columnar-formats-read-back-per-configuration."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-inventory-destination-encryption-and-columnar-formats-read-back-per-configuration"
GROUP = "inventory"
SERVICES = ["s3"]


def _bucket(ctx, s3, stem: str) -> str:
    """A bucket of the check's own, emptied and deleted at the end."""
    name = ctx.unique_name(stem).lower()[:63]
    args = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents") or []:
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _report_key(ctx, kms, partition: str) -> str:
    """A symmetric key S3 may use for this account's inventory reports; deletion scheduled last."""
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "OwnerAdministers", "Effect": "Allow",
             "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "InventoryReportsOnly", "Effect": "Allow",
             "Principal": {"Service": "s3.amazonaws.com"},
             "Action": ["kms:Encrypt", "kms:GenerateDataKey"], "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
        ],
    }
    arn = kms.create_key(
        Description="sim2real inventory report key", Policy=json.dumps(policy),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=arn: _retire_key(kms, k))
    return arn


def _retire_key(kms, key_arn: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _document(cfg_id: str, dest_arn: str, fmt: str, prefix: str, encryption, optional: list,
              filter_prefix: str) -> dict:
    destination = {"Bucket": dest_arn, "Format": fmt, "Prefix": prefix}
    if encryption is not None:
        destination["Encryption"] = encryption
    return {
        "Id": cfg_id,
        "IsEnabled": False,
        "Destination": {"S3BucketDestination": destination},
        "Filter": {"Prefix": filter_prefix},
        "IncludedObjectVersions": "All",
        "OptionalFields": optional,
        "Schedule": {"Frequency": "Weekly"},
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each inventory configuration reads back member by member as put, its destination format and
    SSE-S3, SSE-KMS or absent encryption kept apart from its neighbours' on Get and on List.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/configure-inventory.html
    """
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    key_arn = _report_key(ctx, kms, partition)
    destination = _bucket(ctx, s3, "sim2real-invdst-")
    source = _bucket(ctx, s3, "sim2real-invsrc-")
    dest_arn = f"arn:{partition}:s3:::{destination}"

    wanted = {
        "orc-sse-s3": _document("orc-sse-s3", dest_arn, "ORC", "weekly/orc", {"SSES3": {}},
                                ["Size", "StorageClass"], "logs/"),
        "parquet-sse-kms": _document("parquet-sse-kms", dest_arn, "Parquet", "weekly/parquet",
                                     {"SSEKMS": {"KeyId": key_arn}},
                                     ["ETag", "EncryptionStatus", "LastModifiedDate"], "data/"),
        "csv-plain": _document("csv-plain", dest_arn, "CSV", "weekly/csv", None,
                               ["Size"], "raw/"),
    }
    for cfg_id, doc in wanted.items():
        s3.put_bucket_inventory_configuration(
            Bucket=source, Id=cfg_id, InventoryConfiguration=doc
        )

    for cfg_id, doc in wanted.items():
        got = s3.get_bucket_inventory_configuration(Bucket=source, Id=cfg_id)
        stored = got["InventoryConfiguration"]
        for member in doc:
            assert stored.get(member) == doc[member], (
                f"{cfg_id}: {member} reads back as {stored.get(member)!r}, put as {doc[member]!r}"
            )
        assert set(stored) == set(doc), (
            f"{cfg_id}: Get returned members {sorted(stored)}, put {sorted(doc)}"
        )

    listed = {}
    token = None
    while True:
        page = s3.list_bucket_inventory_configurations(
            Bucket=source, **({"ContinuationToken": token} if token else {})
        )
        for entry in page.get("InventoryConfigurationList") or []:
            listed[entry["Id"]] = entry
        if not page.get("IsTruncated"):
            break
        token = page["NextContinuationToken"]
    assert sorted(listed) == sorted(wanted), (
        f"List returned ids {sorted(listed)}, put {sorted(wanted)}"
    )
    for cfg_id, doc in wanted.items():
        assert listed[cfg_id] == doc, f"{cfg_id}: the List entry {listed[cfg_id]!r} differs from {doc!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
