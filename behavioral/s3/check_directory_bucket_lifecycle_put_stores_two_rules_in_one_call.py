"""directory-bucket-lifecycle-put-stores-two-rules-in-one-call."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-lifecycle-put-stores-two-rules-in-one-call"
GROUP = "lifecycle"
SERVICES = ["s3"]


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
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _directory_bucket(ctx, s3c, ec2) -> str:
    """Create a directory bucket in the first zone of the Region that hosts one."""
    zones = sorted(z["ZoneId"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                 {"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    base = ctx.unique_name("sim2real-lc2-")
    refused = []
    for zone in zones:
        name = f"{base}--{zone}--x-s3"
        try:
            s3c.create_bucket(Bucket=name, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone},
                "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"}})
        except ClientError as exc:
            refused.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_teardown(lambda b=name: s3c.delete_bucket(Bucket=b), "NoSuchBucket"))
        return name
    raise AssertionError(f"no zone accepted a directory bucket: {refused!r}")


def _summary(s3c, bucket: str) -> dict:
    rules = s3c.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    return {r["ID"]: (r.get("Filter"), r.get("Expiration"),
                      r.get("AbortIncompleteMultipartUpload")) for r in rules}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One PutBucketLifecycleConfiguration call stores both rules it carries on a directory bucket;
    a later single-rule put replaces the whole set, and deleting it leaves no configuration.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-create-lc.html
    """
    s3c = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    ec2 = ctx.client("ec2")
    bucket = _directory_bucket(ctx, s3c, ec2)

    sized = {"And": {"Prefix": "logs/", "ObjectSizeGreaterThan": 500,
                     "ObjectSizeLessThan": 64000}}
    uploads = {"Prefix": "uploads/"}
    s3c.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [
        {"ID": "expire-sized-logs", "Status": "Enabled", "Filter": sized,
         "Expiration": {"Days": 7}},
        {"ID": "abort-stale-uploads", "Status": "Enabled", "Filter": uploads,
         "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 3}},
    ]})
    ctx.on_cleanup(_teardown(lambda: s3c.delete_bucket_lifecycle(Bucket=bucket), "NoSuchBucket"))

    both = _summary(s3c, bucket)
    assert sorted(both) == ["abort-stale-uploads", "expire-sized-logs"], (
        f"the stored rule ids are {sorted(both)!r}"
    )
    assert both["expire-sized-logs"] == (sized, {"Days": 7}, None), (
        f"the expiration rule reads back as {both['expire-sized-logs']!r}"
    )
    assert both["abort-stale-uploads"] == (uploads, None, {"DaysAfterInitiation": 3}), (
        f"the multipart-abort rule reads back as {both['abort-stale-uploads']!r}"
    )

    s3c.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [
        {"ID": "abort-stale-uploads", "Status": "Enabled", "Filter": uploads,
         "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 3}},
    ]})
    one = _summary(s3c, bucket)
    assert sorted(one) == ["abort-stale-uploads"], (
        f"a one-rule put left the rule ids {sorted(one)!r}; it replaces the whole configuration"
    )

    s3c.delete_bucket_lifecycle(Bucket=bucket)
    gone = _refusal(lambda: s3c.get_bucket_lifecycle_configuration(Bucket=bucket))
    assert gone == ("NoSuchLifecycleConfiguration", "The bucket lifecycle configuration does not exist"), (
        f"reading the deleted configuration gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
