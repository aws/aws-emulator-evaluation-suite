"""s3-csvcols-versioning-status-values-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-csvcols-versioning-status-values-rejected"
GROUP = "negative-boundary"
SERVICES = ["s3"]

#: The exact MalformedXML message S3 returns for a Status outside the enum, known rather than echoed.
_MALFORMED_XML_MESSAGE = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """PutBucketVersioning rejects "Disabled" and the lowercase "enabled" alike as MalformedXML.

    Wire grades the error envelope alone; this grades that the enum match is case-sensitive and
    that Suspended is the one legal next state, which the positive control confirms.
    """
    s3, bucket = _carve_estate(ctx)
    for bad_status in ("Disabled", "enabled"):
        code, status, message = _error(lambda b=bad_status: s3.put_bucket_versioning(
            Bucket=bucket, VersioningConfiguration={"Status": b}))
        assert (code, status) == ("MalformedXML", 400), (
            f"Status={bad_status!r} must be rejected MalformedXML/400; got {code!r}/{status}"
        )
        assert message == _MALFORMED_XML_MESSAGE, (
            f"Status={bad_status!r} must carry the schema-validation message; got {message!r}"
        )
        still = s3.get_bucket_versioning(Bucket=bucket).get("Status")
        assert still == "Enabled", f"the refused write must leave versioning Enabled; got {still!r}"
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Suspended"})
    now = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert now == "Suspended", f"positive control: Suspended is the legal transition; got {now!r}"


# ===== helpers =====


def _carve_estate(ctx):
    """One hardened bucket: versioned, SSE-S3, block-all public access, SSL-enforced.

    Each setting becomes the PutBucket* call that provisioning it would make; the teardown is
    registered right after create so a later configuration failure cannot strand the bucket.
    """
    import json

    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-scn-csvcols-")
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because it is the one region whose CreateBucket REJECTS a
    # LocationConstraint; the check itself runs in whatever region the target is.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
    )
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
    )
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(_ssl_policy(bucket)))
    return s3, bucket


def _ssl_policy(bucket: str) -> dict:
    """The statement CDK's `enforceSSL: true` synthesises: deny every action over plain HTTP."""
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Principal": {"AWS": "*"},
            "Action": "s3:*",
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }],
    }


def _error(fn) -> tuple[str, int, str]:
    """(error code, HTTP status, message) fn() raises; raises itself when the call SUCCEEDS.

    An emulator accepting input real AWS rejects is the strongest signal there is, so success
    raises its own assertion rather than returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; NoSuchBucket means already-clean."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
