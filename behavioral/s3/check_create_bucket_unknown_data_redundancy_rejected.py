"""create-bucket-unknown-data-redundancy-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-bucket-unknown-data-redundancy-rejected'
GROUP = 'bucket-create'
SERVICES = ['s3']

_SCHEMA = ("MalformedXML",
           "The XML you provided was not well-formed or did not validate against our published schema")


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _head_status(s3, bucket: str) -> int:
    try:
        return s3.head_bucket(Bucket=bucket)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return int(exc.response["ResponseMetadata"]["HTTPStatusCode"])


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket DataRedundancy outside SingleAvailabilityZone and SingleLocalZone fails schema
    validation and creates no bucket; the same name then creates without that member.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dredund-")
    # Registered first: if the bad create is wrongly accepted, the bucket still goes away.
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))

    got = _refusal(lambda: s3.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={"LocationConstraint": ctx.region,
                                   "Bucket": {"DataRedundancy": "TripleRegion"}}))
    assert got == _SCHEMA, f"DataRedundancy TripleRegion gave {got!r}, expected {_SCHEMA!r}"

    status = _head_status(s3, bucket)
    assert status == 404, f"HeadBucket after the refused create answered {status}, expected 404"

    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    status = _head_status(s3, bucket)
    assert status == 200, f"HeadBucket after the plain create answered {status}, expected 200"
    where = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint")
    assert where == ctx.region, f"the created bucket reports location {where!r}, expected {ctx.region!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
