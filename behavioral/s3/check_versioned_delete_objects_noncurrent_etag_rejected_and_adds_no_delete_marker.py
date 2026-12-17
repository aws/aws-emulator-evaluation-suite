"""versioned-delete-objects-noncurrent-etag-rejected-and-adds-no-delete-marker."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "versioned-delete-objects-noncurrent-etag-rejected-and-adds-no-delete-marker"
GROUP = "conditional"
SERVICES = ["s3"]

_PRECONDITION_MESSAGE = "At least one of the pre-conditions you specified did not hold"


def _new_versioned_bucket(ctx, s3) -> str:
    """A uniquely named, tagged bucket with versioning on; its teardown removes every version."""
    bucket = ctx.unique_name("sim2real-behav-vdelcond-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _purge_and_drop_bucket(s3, b))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    status = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert status == "Enabled", f"bucket versioning reads {status!r} after enabling it"
    return bucket


def _purge_and_drop_bucket(s3, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket; anything but NoSuchBucket raises."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                left = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
                if left:
                    raise RuntimeError(f"{len(left)} version(s) survived the purge: {left[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _versions_of(s3, bucket: str, key: str) -> tuple[list[tuple[str, bool]], list[tuple[str, bool]]]:
    """(object versions, delete markers) of exactly ``key``, each as (VersionId, IsLatest)."""
    versions, markers = [], []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        versions += [(v["VersionId"], v["IsLatest"]) for v in page.get("Versions", []) if v["Key"] == key]
        markers += [(m["VersionId"], m["IsLatest"]) for m in page.get("DeleteMarkers", []) if m["Key"] == key]
    return versions, markers


def _status_of(fn) -> str:
    """The HTTP status ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return str(exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"expected the read to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """On a versioned bucket a DeleteObjects ETag is checked against the current version only:
    a noncurrent version's ETag fails that entry with PreconditionFailed and adds no delete marker.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-deletes.html
    """
    s3 = ctx.client("s3")
    bucket = _new_versioned_bucket(ctx, s3)

    held, plain = "held/report.txt", "plain/notes.txt"
    first = s3.put_object(Bucket=bucket, Key=held, Body=b"first revision of the report")
    second = s3.put_object(Bucket=bucket, Key=held, Body=b"second, longer revision of the report")
    other = s3.put_object(Bucket=bucket, Key=plain, Body=b"notes kept beside the report")
    assert first["ETag"] != second["ETag"], (
        f"two different bodies under one key share the ETag {first['ETag']!r}"
    )

    # The held key's entry names its noncurrent version's ETag; the plain key's names its own.
    resp = s3.delete_objects(
        Bucket=bucket,
        Delete={"Objects": [
            {"Key": held, "ETag": first["ETag"]},
            {"Key": plain, "ETag": other["ETag"]},
        ]},
    )
    errors = [(e["Key"], e["Code"], e["Message"]) for e in resp.get("Errors", [])]
    want = [(held, "PreconditionFailed", _PRECONDITION_MESSAGE)]
    assert errors == want, f"Errors were {errors!r}, expected {want!r}"
    deleted = [(d["Key"], d.get("DeleteMarker")) for d in resp.get("Deleted", [])]
    assert deleted == [(plain, True)], (
        f"Deleted was {deleted!r}, expected only {plain!r} with a delete marker"
    )
    plain_marker = resp["Deleted"][0].get("DeleteMarkerVersionId")
    assert plain_marker, f"the plain key's delete names no marker version: {resp['Deleted'][0]!r}"

    held_versions, held_markers = _versions_of(s3, bucket, held)
    assert held_markers == [], f"the refused entry left delete markers {held_markers!r}"
    want_held = sorted([(first["VersionId"], False), (second["VersionId"], True)])
    assert sorted(held_versions) == want_held, (
        f"held key versions are {sorted(held_versions)!r}, expected {want_held!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=held)["Body"].read()
    assert body == b"second, longer revision of the report", (
        f"the held key's current body is {body!r}, not its second revision"
    )

    plain_versions, plain_markers = _versions_of(s3, bucket, plain)
    assert plain_markers == [(plain_marker, True)], (
        f"plain key markers are {plain_markers!r}, expected one latest marker"
    )
    assert plain_versions == [(other["VersionId"], False)], (
        f"plain key versions are {plain_versions!r}, expected its one version kept noncurrent"
    )
    status = _status_of(lambda: s3.head_object(Bucket=bucket, Key=plain))
    assert status == "404", f"a versionless read of the deleted plain key answered {status!r}"
    kept = s3.get_object(Bucket=bucket, Key=plain, VersionId=other["VersionId"])["Body"].read()
    assert kept == b"notes kept beside the report", f"the plain key's kept version reads {kept!r}"

    # The same entry with the current version's ETag is accepted.
    retry = s3.delete_objects(
        Bucket=bucket, Delete={"Objects": [{"Key": held, "ETag": second["ETag"]}]}
    )
    assert retry.get("Errors", []) == [], f"the current ETag was refused: {retry.get('Errors')!r}"
    redone = [(d["Key"], d.get("DeleteMarker")) for d in retry.get("Deleted", [])]
    assert redone == [(held, True)], f"Deleted was {redone!r}, expected {held!r} with a marker"
    held_versions, held_markers = _versions_of(s3, bucket, held)
    assert [latest for _, latest in held_markers] == [True], (
        f"after the accepted delete the held key's markers are {held_markers!r}"
    )
    want_kept = sorted([(first["VersionId"], False), (second["VersionId"], False)])
    assert sorted(held_versions) == want_kept, (
        f"held key versions are {sorted(held_versions)!r}, expected both kept noncurrent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
