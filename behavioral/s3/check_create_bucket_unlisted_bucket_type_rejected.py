"""create-bucket-unlisted-bucket-type-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-bucket-unlisted-bucket-type-rejected"
GROUP = "bucket-configuration"
SERVICES = ["s3"]

SCHEMA_REFUSAL = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)


def _location(region: str) -> dict:
    """The CreateBucketConfiguration a bucket in ``region`` needs; us-east-1 takes none."""
    return {} if region == "us-east-1" else {"LocationConstraint": region}


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket; a missing bucket is done."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refused(ctx, s3, bucket: str, fn):
    """(code, message) of the refusal ``fn`` meets; an accepted create is cleaned up, then fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    raise AssertionError(f"CreateBucket with an unlisted bucket type was accepted: {result!r}")


@tags("axis:rejection", "cap:c1","concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBucket refuses a Bucket.Type outside its enum with MalformedXML and creates nothing,
    while the same request without the Bucket element creates a usable bucket."""
    s3 = ctx.client("s3")
    loc = _location(ctx.region)

    refused_name = ctx.unique_name("sim2real-cbtype-")
    code, message = _refused(
        ctx,
        s3,
        refused_name,
        lambda: s3.create_bucket(
            Bucket=refused_name,
            CreateBucketConfiguration={**loc, "Bucket": {"Type": "GeneralPurpose"}},
        ),
    )
    assert (code, message) == ("MalformedXML", SCHEMA_REFUSAL), (
        f"expected MalformedXML with the schema message, got {code!r}: {message!r}"
    )

    try:
        s3.head_bucket(Bucket=refused_name)
        absent = None
    except ClientError as exc:
        absent = exc.response["Error"]["Code"]
    assert absent == "404", f"the refused bucket name should not exist; HeadBucket gave {absent!r}"

    control = ctx.unique_name("sim2real-cbtype-")
    created = s3.create_bucket(Bucket=control, **({"CreateBucketConfiguration": loc} if loc else {}))
    ctx.on_cleanup(lambda: _drop_bucket(s3, control))
    assert created["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"control CreateBucket answered {created['ResponseMetadata']['HTTPStatusCode']!r}"
    )

    s3.put_object(Bucket=control, Key="probe.txt", Body=b"bucket-type-control")
    body = s3.get_object(Bucket=control, Key="probe.txt")["Body"].read()
    assert body == b"bucket-type-control", f"control bucket returned {body!r} for its object"

    located = s3.get_bucket_location(Bucket=control)["LocationConstraint"]
    assert located == loc.get("LocationConstraint"), (
        f"control bucket location {located!r}, expected {loc.get('LocationConstraint')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
