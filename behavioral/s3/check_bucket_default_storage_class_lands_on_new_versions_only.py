"""bucket-default-storage-class-lands-on-new-versions-only."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-default-storage-class-lands-on-new-versions-only"
GROUP = "default-storage-class"
SERVICES = ["s3"]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _minted_version(written: dict, what: str) -> str:
    """The version id a write in a versioned bucket returned, asserted to be a minted one: an
    opaque, URL-ready string of at most 1,024 bytes, never the ``null`` id."""
    value = written.get("VersionId")
    assert isinstance(value, str) and re.fullmatch(r"\S+", value), (
        f"{what} returned a version id that is not a token: {value!r}")
    assert len(value.encode()) <= 1024 and value != "null", (
        f"{what} returned version id {value!r}, not a minted id of at most 1,024 bytes")
    return value


def _empty_versions(s3, bucket: str) -> None:
    """Delete every version and delete marker the check wrote, so the bucket can go."""
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])


def _classes_by_version(s3, bucket: str, key: str) -> dict:
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key)
    return {
        v["VersionId"]: v["StorageClass"]
        for page in pages for v in page.get("Versions", []) if v["Key"] == key
    }


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A bucket default storage class set after a key was written applies to the key's next
    version only: the earlier version keeps STANDARD and becomes current again when the new one goes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-default-storage-class.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-dscver-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    ctx.on_cleanup(lambda: _empty_versions(s3, bucket))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    key = "catalog/item-7.json"
    older = _minted_version(
        s3.put_object(Bucket=bucket, Key=key, Body=b'{"rev": 1}'), "the first write")

    s3.put_bucket_default_storage_class(
        Bucket=bucket,
        DefaultStorageClassConfiguration={"DefaultStorageClass": "INTELLIGENT_TIERING"})
    newer = _minted_version(
        s3.put_object(Bucket=bucket, Key=key, Body=b'{"rev": 2}'), "the second write")
    assert newer != older, "the second write did not mint a new version id"

    classes = _classes_by_version(s3, bucket, key)
    expected = {older: "STANDARD", newer: "INTELLIGENT_TIERING"}
    assert classes == expected, (
        f"versions listed storage classes {sorted(classes.values())!r}, expected the first "
        "STANDARD and the second INTELLIGENT_TIERING")

    current = s3.head_object(Bucket=bucket, Key=key)
    assert current.get("VersionId") == newer, "HeadObject did not report the newer version"
    assert current.get("StorageClass") == "INTELLIGENT_TIERING", (
        f"the current version reports class {current.get('StorageClass')!r}")
    # HeadObject leaves x-amz-storage-class out for a STANDARD object.
    pinned = s3.head_object(Bucket=bucket, Key=key, VersionId=older)
    assert pinned.get("StorageClass", "STANDARD") == "STANDARD", (
        f"the earlier version now reports class {pinned.get('StorageClass')!r}")

    s3.delete_object(Bucket=bucket, Key=key, VersionId=newer)
    restored = s3.get_object(Bucket=bucket, Key=key)
    body = restored["Body"].read()
    assert body == b'{"rev": 1}', f"after removing the newer version GetObject served {body!r}"
    assert restored.get("VersionId") == older, "the earlier version did not become current"
    assert restored.get("StorageClass", "STANDARD") == "STANDARD", (
        f"the promoted version reports class {restored.get('StorageClass')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
