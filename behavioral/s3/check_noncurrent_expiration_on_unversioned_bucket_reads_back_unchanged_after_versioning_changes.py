"""noncurrent-expiration-on-unversioned-bucket-reads-back-unchanged-after-versioning-changes."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "noncurrent-expiration-on-unversioned-bucket-reads-back-unchanged-after-versioning-changes"
GROUP = "lifecycle-noncurrent"
SERVICES = ["s3"]

_KEY = "ledgers/branch-07.csv"
_RULE = {
    "ID": "trim-old-ledgers",
    "Status": "Enabled",
    "Filter": {"Prefix": "ledgers/"},
    "NoncurrentVersionExpiration": {"NoncurrentDays": 9, "NewerNoncurrentVersions": 2},
}


def _drop_bucket(s3, bucket: str) -> None:
    try:
        pages = list(s3.get_paginator("list_object_versions").paginate(Bucket=bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for page in pages:
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A noncurrent-version expiration rule is accepted on a bucket that has never been versioned,
    and reads back identically once versioning is enabled and again once it is suspended.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-configuration-examples.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ncvx-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    status = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert status is None, f"a new bucket reported versioning status {status!r}"

    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [_RULE]})
    stored = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert stored == [_RULE], f"on the unversioned bucket the rules read back as {stored!r}"

    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    first = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"opening balance")["VersionId"]
    second = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"closing balance")["VersionId"]
    assert first != second and "null" not in (first, second), (
        f"two writes after enabling versioning returned version ids of shape {(len(first), len(second))!r}"
    )
    versions = [
        (v["VersionId"] == second, v["IsLatest"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=_KEY)
        for v in page.get("Versions", [])
    ]
    assert sorted(versions) == [(False, False), (True, True)], (
        f"the key's versions (is-second, is-latest) were {versions!r}"
    )
    old = s3.get_object(Bucket=bucket, Key=_KEY, VersionId=first)["Body"].read()
    assert old == b"opening balance", f"the noncurrent version read back {old!r}"

    enabled = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert enabled == [_RULE], f"with versioning enabled the rules read back as {enabled!r}"

    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Suspended"})
    suspended = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert suspended == [_RULE], f"with versioning suspended the rules read back as {suspended!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
