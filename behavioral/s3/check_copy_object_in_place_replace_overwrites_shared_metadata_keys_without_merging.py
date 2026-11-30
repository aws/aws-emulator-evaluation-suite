"""copy-object-in-place-replace-overwrites-shared-metadata-keys-without-merging."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-in-place-replace-overwrites-shared-metadata-keys-without-merging"
GROUP = "metadata-edit"
SERVICES = ["s3"]

_KEY = "catalog/item.json"
_BODY = b'{"sku": "A-100", "qty": 4}'
_ORIGINAL = {"colour": "red", "size": "small"}
_EDITED = {"colour": "blue", "finish": "matte"}


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Copying an object onto itself with REPLACE overwrites a shared metadata key's value and drops
    unrestated keys instead of merging; the prior version keeps its metadata and can be restored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/copy-object.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mdedit")[:63].lower()
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    original = s3.put_object(
        Bucket=bucket, Key=_KEY, Body=_BODY, ContentType="application/json", Metadata=_ORIGINAL
    )["VersionId"]

    edited = s3.copy_object(
        Bucket=bucket,
        Key=_KEY,
        CopySource={"Bucket": bucket, "Key": _KEY},
        MetadataDirective="REPLACE",
        ContentType="application/json",
        Metadata=_EDITED,
    )
    edited_version = edited["VersionId"]
    assert edited_version != original, "the in-place copy did not create a new version"

    head = s3.head_object(Bucket=bucket, Key=_KEY)
    assert head["Metadata"] == _EDITED, (
        f"after an in-place REPLACE the current metadata is {head['Metadata']!r}; expected exactly "
        f"{_EDITED!r}, with colour overwritten and size dropped rather than merged"
    )
    assert head["VersionId"] == edited_version, (
        "a versionless HeadObject does not read the version the copy created"
    )

    prior = s3.head_object(Bucket=bucket, Key=_KEY, VersionId=original)
    assert prior["Metadata"] == _ORIGINAL, (
        f"the version the copy read from now carries {prior['Metadata']!r}, not {_ORIGINAL!r}"
    )

    restored = s3.copy_object(
        Bucket=bucket,
        Key=_KEY,
        CopySource={"Bucket": bucket, "Key": _KEY, "VersionId": original},
    )
    assert restored.get("CopySourceVersionId") == original, (
        "the restoring copy did not report the older version as its source"
    )
    current = s3.get_object(Bucket=bucket, Key=_KEY)
    assert (current["Metadata"], current["Body"].read()) == (_ORIGINAL, _BODY), (
        f"copying the older version back gave metadata {current['Metadata']!r}; expected "
        f"{_ORIGINAL!r} and the original body"
    )

    versions = [
        v["VersionId"]
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=_KEY)
        for v in page.get("Versions", [])
        if v["Key"] == _KEY
    ]
    assert sorted(versions) == sorted([original, edited_version, restored["VersionId"]]), (
        f"the key holds {len(versions)} versions; expected the original, the edit and the restore"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
