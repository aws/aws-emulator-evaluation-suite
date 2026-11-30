"""directory-bucket-inventory-unsupported-optional-field-rejected."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-inventory-unsupported-optional-field-rejected"
GROUP = "inventory"
SERVICES = ["s3"]

# The optional fields S3 Inventory accepts for a directory bucket.
_DIRECTORY_FIELDS = [
    "Size", "LastModifiedDate", "StorageClass", "ETag", "IsMultipartUploaded",
    "EncryptionStatus", "BucketKeyStatus", "ChecksumAlgorithm", "LifecycleExpirationDate",
]


def _control(ctx):
    """S3 for directory-bucket control calls, which take no S3 Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _refusal(fn):
    """(code, message) of the refusal fn() meets; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {got!r}")


def _gone(fn, *codes: str):
    """Run a delete, treating only the resource's own not-found codes as already done."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _report_bucket(ctx, s3, source_arn: str) -> str:
    """A general purpose bucket that admits inventory reports from ``source_arn`` and itself."""
    name = ctx.unique_name("sim2real-invdst-")
    params = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _gone(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "InventoryReports",
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{name}/*",
            "Condition": {
                "ArnLike": {"aws:SourceArn": [source_arn, f"arn:aws:s3:::{name}"]},
                "StringEquals": {"aws:SourceAccount": ctx.account,
                                 "s3:x-amz-acl": "bucket-owner-full-control"},
            },
        }],
    }
    s3.put_bucket_policy(Bucket=name, Policy=json.dumps(policy))
    return name


def _inventory(report_bucket: str, account: str, fields: list) -> dict:
    return {
        "Id": "weekly-report",
        "IsEnabled": True,
        "IncludedObjectVersions": "Current",
        "Schedule": {"Frequency": "Weekly"},
        "Destination": {"S3BucketDestination": {
            "Bucket": f"arn:aws:s3:::{report_bucket}", "AccountId": account, "Format": "CSV",
        }},
        "OptionalFields": fields,
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a directory bucket, an inventory naming ObjectOwner, outside its supported field set, is
    refused with MalformedXML and the stored fields stay; a general purpose bucket stores it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_InventoryConfiguration.html
    """
    s3 = _control(ctx)
    ec2 = ctx.client("ec2")
    zone_ids = sorted(
        z["ZoneId"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                     {"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert zone_ids, "the region lists no available zone"
    base = ctx.unique_name("sim2real-invdir-").lower().rstrip("-")

    # Not every zone serves directory buckets: take the first that accepts one.
    bucket = None
    refusals = {}
    for zone_id in zone_ids:
        name = f"{base}--{zone_id}--x-s3"
        try:
            s3.create_bucket(Bucket=name, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
            })
        except ClientError as exc:
            refusals[zone_id] = exc.response["Error"]["Code"]
            continue
        ctx.on_cleanup(lambda n=name: _gone(lambda: s3.delete_bucket(Bucket=n), "NoSuchBucket"))
        bucket = name
        break
    assert bucket, f"no zone accepted a directory bucket: {refusals!r}"
    source_arn = f"arn:aws:s3express:{ctx.region}:{ctx.account}:bucket/{bucket}"
    report = _report_bucket(ctx, ctx.client("s3"), source_arn)

    s3.put_bucket_inventory_configuration(
        Bucket=bucket, Id="weekly-report",
        InventoryConfiguration=_inventory(report, ctx.account, _DIRECTORY_FIELDS),
    )
    ctx.on_cleanup(lambda: _gone(
        lambda: s3.delete_bucket_inventory_configuration(Bucket=bucket, Id="weekly-report"),
        "NoSuchConfiguration", "NoSuchBucket"))
    stored = s3.get_bucket_inventory_configuration(Bucket=bucket, Id="weekly-report")
    kept = stored["InventoryConfiguration"].get("OptionalFields")
    assert sorted(kept or []) == sorted(_DIRECTORY_FIELDS), (
        f"the supported directory-bucket fields read back as {kept!r}"
    )

    got = _refusal(lambda: s3.put_bucket_inventory_configuration(
        Bucket=bucket, Id="weekly-report",
        InventoryConfiguration=_inventory(report, ctx.account, _DIRECTORY_FIELDS + ["ObjectOwner"]),
    ))
    assert got == ("MalformedXML", "The XML you provided was not well-formed or did not validate "
                   "against our published schema"), (
        f"adding ObjectOwner to a directory bucket's inventory answered {got!r}"
    )
    # ObjectOwner itself is a valid field: a general purpose bucket stores it.
    gp = ctx.client("s3")
    gp.put_bucket_inventory_configuration(
        Bucket=report, Id="weekly-report",
        InventoryConfiguration=_inventory(report, ctx.account, ["Size", "ObjectOwner"]),
    )
    ctx.on_cleanup(lambda: _gone(
        lambda: gp.delete_bucket_inventory_configuration(Bucket=report, Id="weekly-report"),
        "NoSuchConfiguration", "NoSuchBucket"))
    general = gp.get_bucket_inventory_configuration(Bucket=report, Id="weekly-report")
    general_fields = general["InventoryConfiguration"].get("OptionalFields")
    assert sorted(general_fields or []) == ["ObjectOwner", "Size"], (
        f"a general purpose bucket stored the fields {general_fields!r}"
    )

    after = s3.get_bucket_inventory_configuration(Bucket=bucket, Id="weekly-report")
    after_fields = after["InventoryConfiguration"].get("OptionalFields")
    assert sorted(after_fields or []) == sorted(_DIRECTORY_FIELDS), (
        f"the refused update changed the stored fields to {after_fields!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
