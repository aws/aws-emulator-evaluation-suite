"""copy-object-into-a-directory-bucket-with-the-copy-annotation-directive-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-into-a-directory-bucket-with-the-copy-annotation-directive-rejected"
GROUP = "annotations"
SERVICES = ["s3"]

# Directory buckets live in one Availability Zone, named by its account-independent AZ ID.
_ZONE_IDS = {
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
}


def _refused(fn):
    """(http status, code, message) of the S3 error ``fn()`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return status, err.get("Code"), err.get("Message")
    raise AssertionError(f"S3 accepted a request it should refuse: {answer!r}")


def _drop(objects, control, bucket: str) -> None:
    """Delete every object through ``objects``, then the bucket through ``control``."""
    try:
        for page in objects.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                objects.delete_object(Bucket=bucket, Key=item["Key"])
        control.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _directory_bucket(ctx, s3, control) -> str:
    """Create a directory bucket in the first zone of this Region that accepts one."""
    zones = _ZONE_IDS.get(ctx.region)
    assert zones, f"no directory bucket Availability Zone IDs are listed for {ctx.region!r}"
    stem = ctx.unique_name("sim2real-behav-dirann-")
    errors = []
    for zone in zones:
        name = f"{stem}--{zone}--x-s3"
        try:
            control.create_bucket(Bucket=name, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone},
                "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
            })
        except ClientError as exc:
            errors.append((zone, exc.response["Error"].get("Code")))
            continue
        ctx.on_cleanup(lambda b=name: _drop(s3, control, b))
        return name
    raise AssertionError(f"no zone of {ctx.region!r} accepted a directory bucket: {errors!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CopyObject into a directory bucket with AnnotationDirective COPY is refused as not implemented
    and writes nothing, while the same copy with EXCLUDE lands the source bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html
    """
    s3 = ctx.client("s3")
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))

    source_bucket = ctx.unique_name("sim2real-behav-dirsrc-")
    params = {"Bucket": source_bucket}
    # CreateBucket refuses a LocationConstraint naming its default Region, us-east-1.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop(s3, s3, source_bucket))
    s3.put_bucket_tagging(Bucket=source_bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    source = "batches/input.csv"
    body = b"id,qty\n1,4\n2,9\n"
    s3.put_object(Bucket=source_bucket, Key=source, Body=body)
    s3.put_object_annotation(Bucket=source_bucket, Key=source, AnnotationName="origin",
                             AnnotationPayload=b"nightly export")

    target = _directory_bucket(ctx, s3, control)
    copy_from = {"Bucket": source_bucket, "Key": source}

    # Legal neighbour: excluding annotations makes the copy into the directory bucket succeed.
    excluded = "batches/excluded.csv"
    s3.copy_object(Bucket=target, Key=excluded, CopySource=copy_from, AnnotationDirective="EXCLUDE")
    landed = s3.get_object(Bucket=target, Key=excluded)["Body"].read()
    assert landed == body, f"the EXCLUDE copy in the directory bucket holds {landed!r}"

    refused_key = "batches/with-annotations.csv"
    got = _refused(lambda: s3.copy_object(Bucket=target, Key=refused_key, CopySource=copy_from,
                                          AnnotationDirective="COPY"))
    assert got == (501, "NotImplemented", "Annotations are not supported for S3 directory buckets."), (
        f"copying annotations into a directory bucket answered {got!r}")
    absent = _refused(lambda: s3.get_object(Bucket=target, Key=refused_key))
    assert absent == (404, "NoSuchKey", "The specified key does not exist."), (
        f"reading the refused copy answered {absent!r}")

    kept = s3.list_object_annotations(Bucket=source_bucket, Key=source).get("Annotations", [])
    assert [a["AnnotationName"] for a in kept] == ["origin"], (
        f"the source annotations became {kept!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
