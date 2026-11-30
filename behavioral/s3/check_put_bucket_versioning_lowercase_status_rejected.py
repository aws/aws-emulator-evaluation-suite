"""put-bucket-versioning-lowercase-status-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-bucket-versioning-lowercase-status-rejected"
GROUP = "versioning"
SERVICES = ["s3"]

SCHEMA_REFUSAL = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket; a missing bucket counts as gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _rejection(fn):
    """(code, message) of the ClientError ``fn`` raises; success is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"PutBucketVersioning with Status 'enabled' was accepted: {result!r}")


def _version_ids(s3, bucket: str, key: str) -> list:
    """Every VersionId S3 lists for exactly ``key``."""
    ids = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        ids.extend(v["VersionId"] for v in page.get("Versions", []) if v["Key"] == key)
    return ids


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Versioning Status is case-sensitive: 'enabled' is refused with MalformedXML and overwrites
    keep replacing the single null version, while 'Enabled' makes the next overwrite a new version."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-verstat-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    key = "ledger.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"first")

    got = _rejection(
        lambda: s3.put_bucket_versioning(
            Bucket=bucket, VersioningConfiguration={"Status": "enabled"}
        )
    )
    assert got == ("MalformedXML", SCHEMA_REFUSAL), (
        f"expected MalformedXML with the schema message, got {got!r}"
    )

    state = s3.get_bucket_versioning(Bucket=bucket)
    assert "Status" not in state, f"refused call still set versioning: {state.get('Status')!r}"

    s3.put_object(Bucket=bucket, Key=key, Body=b"second")
    unversioned = _version_ids(s3, bucket, key)
    assert unversioned == ["null"], (
        f"an overwrite in a never-versioned bucket should leave one null version, got {unversioned!r}"
    )

    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    status = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert status == "Enabled", f"after Status 'Enabled' the bucket reports {status!r}"

    third = s3.put_object(Bucket=bucket, Key=key, Body=b"third")
    new_id = third.get("VersionId")
    assert new_id and new_id != "null", f"a versioned write returned VersionId {new_id!r}"

    versions = _version_ids(s3, bucket, key)
    assert sorted(versions) == sorted(["null", new_id]), (
        f"expected the null version plus one real version, got {len(versions)} ids {versions!r}"
    )
    kept = s3.get_object(Bucket=bucket, Key=key, VersionId="null")["Body"].read()
    assert kept == b"second", f"the null version should hold the pre-versioning bytes, got {kept!r}"
    latest = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert latest == b"third", f"the current version should be the last write, got {latest!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
