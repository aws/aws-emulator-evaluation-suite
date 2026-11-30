"""s3-csv-estate-bucket-config-round-trips."""

from __future__ import annotations

import json

from behavioral_harness import tags
from botocore.exceptions import ClientError


CHECK = "s3-csv-estate-bucket-config-round-trips"
GROUP = "csv-estate-config"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Versioning reads back Enabled, the keyless aws:kms default reads back with BucketKeyEnabled
    false, all four public-access-block flags read back true though none was ever requested, and
    the deny-insecure-transport policy round-trips statement for statement.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-cfg-")
    arn = f"arn:aws:s3:::{bucket}"
    stmt = {"Effect": "Deny", "Principal": {"AWS": "*"}, "Action": "s3:*",
            "Resource": [arn, f"{arn}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}}}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [stmt]}))
    ver = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert ver == "Enabled", f"versioning must read Enabled; got {ver!r}"
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    default = rules[0]["ApplyServerSideEncryptionByDefault"]
    assert (len(rules), default.get("SSEAlgorithm"), "KMSMasterKeyID" in default) == (1, "aws:kms", False), (
        f"one aws:kms rule naming no key must round-trip; got {rules!r}"
    )
    assert rules[0].get("BucketKeyEnabled") is False, (
        f"BucketKeyEnabled must default to false; got {rules[0].get('BucketKeyEnabled')!r}"
    )
    pab = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    assert pab == {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True,
                   "RestrictPublicBuckets": True}, f"a new bucket must block all public access; got {pab!r}"
    got = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])["Statement"]
    assert len(got) == 1, f"the policy must hold the one statement written; got {got!r}"
    got = got[0]
    assert (got["Effect"], got["Action"], sorted(got["Resource"]), got["Condition"]) == (
        "Deny", "s3:*", sorted(stmt["Resource"]), stmt["Condition"]), (
        f"the deny-insecure-transport statement must round-trip; got {got!r}"
    )


def _estate_bucket(ctx, s3, prefix: str, *, kms: bool = True, versioned: bool = True) -> str:
    """Versioned, SSE-KMS with the AWS managed key, public access blocked (the S3 default).
    The teardown is registered right after the create."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    if versioned:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    if kms:
        s3.put_bucket_encryption(
            Bucket=bucket,
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]},
        )
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Drop the policy, abort uploads, delete every version and delete marker, then the bucket.
    Returns only on the resource's own not-found codes; raises everything else."""
    s3 = ctx.client("s3")
    try:
        try:
            s3.delete_bucket_policy(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
