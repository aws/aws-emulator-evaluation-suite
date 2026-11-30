"""versioned-bucket-delete-with-noncurrent-versions-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "versioned-bucket-delete-with-noncurrent-versions-rejected"
GROUP = "bucket-configuration"
SERVICES = ["s3"]

#: Two independent keyspaces sharing one bucket, so the version history can be purged one at a
#: time instead of all at once.
TENANTS = ("onyx-test", "demo-tenant")
INDEX_HTML = b"""<!DOCTYPE html>
<html><head><title>Tenant Application</title></head>
<body><h1>Welcome</h1><script src="app.js"></script></body>
</html>"""

#: The exact messages real AWS returns for these two refusals.
_BUCKET_NOT_EMPTY_MSG = (
    "The bucket you tried to delete is not empty. You must delete all versions in "
    "the bucket."
)
_NO_SUCH_BUCKET_MSG = "The specified bucket does not exist"


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """DeleteBucket keeps refusing BucketNotEmpty until every tenant's noncurrent version and
    delete marker are gone: purging one tenant's history while the other's remains is not enough."""
    s3 = ctx.client("s3")
    bucket = _tenant_services_bucket(ctx, s3, "sim2real-cfmt-del-")
    keys = {t: f"{t}/index.html" for t in TENANTS}
    for key in keys.values():
        s3.put_object(Bucket=bucket, Key=key, Body=INDEX_HTML, ContentType="text/html")
        s3.delete_object(Bucket=bucket, Key=key)
    current = s3.list_objects_v2(Bucket=bucket).get("KeyCount")
    assert current == 0, f"after deleting every key the current listing holds {current!r}"

    got = _error(lambda: s3.delete_bucket(Bucket=bucket))
    assert got == ("BucketNotEmpty", _BUCKET_NOT_EMPTY_MSG), (
        f"deleting a bucket with noncurrent versions was refused with {got!r}, expected "
        f"('BucketNotEmpty', {_BUCKET_NOT_EMPTY_MSG!r})"
    )
    by_key = _versions_by_key(s3, bucket)
    assert set(by_key) == set(keys.values()), (
        f"expected both tenant keys {sorted(keys.values())!r} in the version history, got "
        f"{sorted(by_key)!r}"
    )
    for key, version_ids in by_key.items():
        assert len(version_ids) == 2, (
            f"{key!r} must hold one version and one delete marker, got {len(version_ids)}"
        )

    # Purge only the first tenant's history. The second tenant's version and marker still remain,
    # so DeleteBucket must keep refusing: BucketNotEmpty is "any version left", not a threshold.
    first_key = keys[TENANTS[0]]
    s3.delete_objects(Bucket=bucket, Delete={
        "Objects": [{"Key": first_key, "VersionId": vid} for vid in by_key[first_key]]})
    got = _error(lambda: s3.delete_bucket(Bucket=bucket))
    assert got == ("BucketNotEmpty", _BUCKET_NOT_EMPTY_MSG), (
        f"the first tenant's history is purged but the second tenant's remains; expected the same "
        f"refusal ('BucketNotEmpty', {_BUCKET_NOT_EMPTY_MSG!r}), got {got!r}"
    )

    second_key = keys[TENANTS[1]]
    s3.delete_objects(Bucket=bucket, Delete={
        "Objects": [{"Key": second_key, "VersionId": vid} for vid in by_key[second_key]]})
    s3.delete_bucket(Bucket=bucket)
    gone = _poll_until(lambda: _versions_error(s3, bucket), lambda c: c[0] == "NoSuchBucket",
                       timeout_s=120, description=f"{bucket} to stop answering ListObjectVersions")
    assert gone == ("NoSuchBucket", _NO_SUCH_BUCKET_MSG), f"the deleted bucket still answers: {gone!r}"


def _versions_by_key(s3, bucket: str) -> dict[str, list[str]]:
    """Every version id and delete-marker id for bucket, grouped by key."""
    page = s3.list_object_versions(Bucket=bucket)
    by_key: dict[str, list[str]] = {}
    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
        by_key.setdefault(v["Key"], []).append(v["VersionId"])
    return by_key


def _versions_error(s3, bucket: str) -> tuple[str, str]:
    """(code, message) of ListObjectVersions on bucket; ("<succeeded>", "") if it SUCCEEDS."""
    try:
        s3.list_object_versions(Bucket=bucket)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return "<succeeded>", ""


def _poll_until(probe, predicate, *, timeout_s, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return it, or fail naming the last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s (last: {last!r})")


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error to read")


def _ssl_deny_policy(bucket: str) -> dict:
    """The estate's bucket policy: one statement denying every non-TLS request, nothing else."""
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyNonSSL",
            "Effect": "Deny",
            "Principal": {"AWS": "*"},
            "Action": "s3:*",
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }],
    }


def _tenant_services_bucket(ctx, s3, prefix: str) -> str:
    """The estate's tenant-services bucket: versioned, SSE-S3, all four public-access blocks on,
    and the SSL-deny policy — with the paginated version-aware teardown registered first."""
    bucket = ctx.unique_name(prefix).lower()
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region whose CreateBucket REJECTS a LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(_ssl_deny_policy(bucket)))
    return bucket


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
