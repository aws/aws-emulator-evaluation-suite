"""unversioned-delete-leaves-no-version-to-recover."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unversioned-delete-leaves-no-version-to-recover"
GROUP = "delete"
SERVICES = ["s3"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _gone(fn, *codes: str):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return undo


def _empty(s3, bucket: str) -> None:
    """Delete every version and delete marker in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    create = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone(lambda: _empty(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _entries(s3, bucket: str, key: str) -> tuple[list, list]:
    versions, markers = [], []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        versions += [v for v in page.get("Versions", []) if v["Key"] == key]
        markers += [m for m in page.get("DeleteMarkers", []) if m["Key"] == key]
    return versions, markers


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Deleting from a bucket without versioning removes the object for good: no version or marker.

    The same delete in a versioned twin leaves a marker and a readable prior version.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/DeletingObjects.html
    """
    s3 = ctx.client("s3")
    plain = _bucket(ctx, s3, "sim2real-behav-delp-")
    kept = _bucket(ctx, s3, "sim2real-behav-delv-")
    s3.put_bucket_versioning(Bucket=kept, VersioningConfiguration={"Status": "Enabled"})
    state = s3.get_bucket_versioning(Bucket=kept).get("Status")
    assert state == "Enabled", f"the twin bucket's versioning reads {state!r}, not 'Enabled'"

    key = "reports/q3.csv"
    body = b"region,total\nwest,42\n"
    s3.put_object(Bucket=plain, Key=key, Body=body)
    put_kept = s3.put_object(Bucket=kept, Key=key, Body=body)
    kept_version = put_kept.get("VersionId")
    assert kept_version, f"a write to the versioned twin returned no VersionId: {put_kept!r}"

    gone = s3.delete_object(Bucket=plain, Key=key)
    assert "DeleteMarker" not in gone and "VersionId" not in gone, (
        f"deleting from the unversioned bucket reported DeleteMarker={gone.get('DeleteMarker')!r} "
        f"VersionId={gone.get('VersionId')!r}; expected neither"
    )
    got = _refusal(lambda: s3.get_object(Bucket=plain, Key=key))
    assert got == ("NoSuchKey", "The specified key does not exist."), (
        f"reading the deleted key from the unversioned bucket answered {got!r}"
    )
    got = _refusal(lambda: s3.get_object(Bucket=plain, Key=key, VersionId="null"))
    assert got == ("NoSuchVersion", "The specified version does not exist."), (
        f"reading the deleted key's null version from the unversioned bucket answered {got!r}"
    )
    versions, markers = _entries(s3, plain, key)
    assert versions == [] and markers == [], (
        f"the unversioned bucket still lists {len(versions)} version(s) and {len(markers)} "
        f"delete marker(s) for the deleted key"
    )

    marked = s3.delete_object(Bucket=kept, Key=key)
    assert marked.get("DeleteMarker") is True, (
        f"deleting from the versioned twin reported DeleteMarker={marked.get('DeleteMarker')!r}"
    )
    got = _refusal(lambda: s3.get_object(Bucket=kept, Key=key))
    assert got == ("NoSuchKey", "The specified key does not exist."), (
        f"a plain read of the key behind the twin's delete marker answered {got!r}"
    )
    prior = s3.get_object(Bucket=kept, Key=key, VersionId=kept_version)["Body"].read()
    assert prior == body, f"the twin's prior version reads {prior!r}, expected {body!r}"
    versions, markers = _entries(s3, kept, key)
    assert [v["VersionId"] for v in versions] == [kept_version] and len(markers) == 1, (
        f"the twin lists {len(versions)} version(s) and {len(markers)} delete marker(s); "
        f"expected its one written version and one marker"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
