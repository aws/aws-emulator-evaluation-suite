"""s3-objver-pre-versioning-object-lists-as-the-null-version."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-objver-pre-versioning-object-lists-as-the-null-version"
GROUP = "object-version-derivation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An object written before versioning lists as version id "null", current, until it is demoted.

    An unversioned delete hides it behind a delete marker's own real id instead of destroying it:
    the marker becomes current and the null version stays readable by the literal VersionId "null".
    """
    s3 = ctx.client("s3")
    bucket = _new_versioned_bucket(ctx, s3, "sim2real-scn-objver-null-", versioned=False)
    pre = s3.put_object(Bucket=bucket, Key=_PROD_KEY, Body=_PROD_BODY, ContentType="text/plain")
    assert "VersionId" not in pre, (
        f"a put into a never-versioned bucket returns no VersionId; got {pre.get('VersionId')!r}"
    )
    status = s3.get_bucket_versioning(Bucket=bucket)
    assert "Status" not in status, f"a never-versioned bucket reports no Status; got {status.get('Status')!r}"
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    versions, _ = _all_versions(s3, bucket)
    assert [(v["Key"], v["VersionId"], v["IsLatest"], v["Size"]) for v in versions] == [
        (_PROD_KEY, "null", True, len(_PROD_BODY))], (
        f"the pre-versioning object must list as the 'null' version, current; got {versions!r}"
    )

    # An unversioned delete on a key whose only version IS "null" must mark it, not erase it.
    deleted = s3.delete_object(Bucket=bucket, Key=_PROD_KEY)
    assert deleted.get("DeleteMarker") is True, (
        f"deleting the null version without a VersionId must place a marker; got {deleted!r}"
    )
    marker_version = deleted.get("VersionId")
    assert marker_version not in (None, "null"), (
        f"the delete marker covering a null version must itself carry a real version id, not "
        f"'null'; got {marker_version!r}"
    )

    versions, markers = _all_versions(s3, bucket)
    assert [(m["Key"], m["VersionId"], m["IsLatest"]) for m in markers] == [
        (_PROD_KEY, marker_version, True)], (
        f"the marker must be the sole, current entry for the key; got {markers!r}"
    )
    assert [(v["Key"], v["VersionId"], v["IsLatest"]) for v in versions] == [
        (_PROD_KEY, "null", False)], (
        f"the null version must survive, demoted behind the marker; got {versions!r}"
    )

    try:
        s3.get_object(Bucket=bucket, Key=_PROD_KEY)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
        assert got == ("NoSuchKey", "The specified key does not exist."), (
            f"a plain GET of a key hidden behind a marker must 404 NoSuchKey with AWS's own "
            f"message; got {got!r}"
        )
    else:
        raise AssertionError("GetObject succeeded on a key hidden behind a delete marker")

    surfaced = s3.get_object(Bucket=bucket, Key=_PROD_KEY, VersionId="null")
    assert surfaced["Body"].read() == _PROD_BODY, (
        "the marker must hide, not destroy, the null version: a VersionId-pinned GET must still "
        "return the original pre-versioning bytes"
    )


_PROD_KEY = "prod_data.txt"
_PROD_BODY = b"Production data for e-commerce system"


def _new_versioned_bucket(ctx, s3, prefix: str, *, versioned: bool = True) -> str:
    """A uniquely-named bucket, versioning enabled, whose empty-and-delete teardown is registered at once."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    # us-east-1 is the one region-pinned case: S3 refuses a LocationConstraint naming it.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket. A failed delete raises."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
            if failed:
                raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _all_versions(s3, bucket: str, **kwargs) -> tuple[list, list]:
    """Every version and every delete marker, following KeyMarker/VersionIdMarker to the end."""
    versions: list = []
    markers: list = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, **kwargs):
        versions += page.get("Versions") or []
        markers += page.get("DeleteMarkers") or []
    return versions, markers


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
