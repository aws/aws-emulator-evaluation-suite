"""s3-csv-delete-marker-hides-the-tag-set-and-get-tagging-by-marker-version-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-csv-delete-marker-hides-the-tag-set-and-get-tagging-by-marker-version-rejected"
GROUP = "csv-object-versions"
SERVICES = ["s3"]

_TAG_SET = [{"Key": "schema", "Value": "people-v1"}]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Unlike GetObject's NoSuchKey, GetObjectTagging refuses a delete-marker-hidden key with 405
    MethodNotAllowed however it is addressed. Deleting the marker resurrects the original tag set.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-dm-")
    v1 = _seed(s3, bucket)["VersionId"]
    s3.put_object_tagging(Bucket=bucket, Key=_KEY, Tagging={"TagSet": _TAG_SET})

    ctl = s3.get_object_tagging(Bucket=bucket, Key=_KEY)
    assert (ctl["TagSet"], ctl.get("VersionId")) == (_TAG_SET, v1), (
        f"positive control: the tag set must read back on version {v1!r} before the delete; "
        f"got {(ctl['TagSet'], ctl.get('VersionId'))!r}"
    )

    deleted = s3.delete_object(Bucket=bucket, Key=_KEY)
    marker = deleted.get("VersionId")
    assert deleted.get("DeleteMarker") is True and marker and marker != v1, (
        f"a versioned delete must return a new delete-marker version; got {deleted!r}"
    )

    err, status, hdrs = _error(lambda: s3.get_object_tagging(Bucket=bucket, Key=_KEY))
    assert (
        err.get("Code"), err.get("Message"), status,
        hdrs.get("x-amz-delete-marker"), hdrs.get("x-amz-version-id"),
    ) == ("MethodNotAllowed", _METHOD_NOT_ALLOWED_MSG, 405, "true", marker), (
        f"an unqualified GetObjectTagging on a key hidden by a delete marker must be 405 "
        f"MethodNotAllowed flagged as delete marker {marker!r} — unlike GetObject's NoSuchKey, "
        f"GetObjectTagging has no unversioned-key form of the refusal; got "
        f"{(err.get('Code'), err.get('Message'), status, hdrs.get('x-amz-delete-marker'), hdrs.get('x-amz-version-id'))!r}"
    )
    assert (err.get("Method"), err.get("ResourceType")) == ("GET", "DeleteMarker"), (
        f"the refusal must name the refused Method and the ResourceType DeleteMarker, the same "
        f"detail GetObject's own refusal carries; got {(err.get('Method'), err.get('ResourceType'))!r}"
    )

    err, status, hdrs = _error(
        lambda: s3.get_object_tagging(Bucket=bucket, Key=_KEY, VersionId=marker)
    )
    assert (
        err.get("Code"), err.get("Message"), status,
        hdrs.get("x-amz-delete-marker"), hdrs.get("x-amz-version-id"),
    ) == ("MethodNotAllowed", _METHOD_NOT_ALLOWED_MSG, 405, "true", marker), (
        f"GetObjectTagging addressed by the delete marker's own VersionId must answer identically "
        f"to the unqualified form; got "
        f"{(err.get('Code'), err.get('Message'), status, hdrs.get('x-amz-delete-marker'), hdrs.get('x-amz-version-id'))!r}"
    )
    assert (err.get("Method"), err.get("ResourceType")) == ("GET", "DeleteMarker"), (
        f"the VersionId-addressed refusal must carry the same Method/ResourceType detail as the "
        f"unqualified one; got {(err.get('Method'), err.get('ResourceType'))!r}"
    )

    kept = s3.get_object_tagging(Bucket=bucket, Key=_KEY, VersionId=v1)
    assert (kept["TagSet"], kept.get("VersionId")) == (_TAG_SET, v1), (
        f"the original version's tag set must survive the delete; got "
        f"{(kept['TagSet'], kept.get('VersionId'))!r}"
    )

    s3.delete_object(Bucket=bucket, Key=_KEY, VersionId=marker)
    restored = s3.get_object_tagging(Bucket=bucket, Key=_KEY)
    assert (restored["TagSet"], restored.get("VersionId")) == (_TAG_SET, v1), (
        f"deleting the marker must resurrect the key with its original tag set on version {v1!r}; "
        f"got {(restored['TagSet'], restored.get('VersionId'))!r}"
    )


# ===== self-contained plumbing =====
#: The seeded object, byte for byte
#: (no trailing newline: 58 bytes, a header and three rows).
_CSV = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"
_KEY = "sample.csv"

#: The message real AWS returns on MethodNotAllowed for a delete-marker's own resource.
_METHOD_NOT_ALLOWED_MSG = "The specified method is not allowed against this resource."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _estate_bucket(ctx, s3, prefix: str, *, kms: bool = True, versioned: bool = True) -> str:
    """The bucket's shape: versioned, SSE-KMS with the AWS managed key, public access
    blocked (the S3 default). The teardown is registered right after the create."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    if versioned:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    if kms:
        s3.put_bucket_encryption(
            Bucket=bucket,
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]},
        )
    return bucket


def _seed(s3, bucket: str, key: str = None, body: bytes = None, **kwargs) -> dict:
    """PutObject the seeded CSV as BucketDeployment does (Content-Type guessed from .csv)."""
    return s3.put_object(Bucket=bucket, Key=key or _KEY, Body=_CSV if body is None else body,
                         ContentType="text/csv", **kwargs)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every version and delete marker, then the bucket; a failure raises."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads") or []:
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
            if resp.get("Errors"):
                raise AssertionError(
                    f"could not delete {len(resp['Errors'])} version(s) in {bucket}: "
                    f"{resp['Errors'][:3]!r}"
                )
    s3.delete_bucket(Bucket=bucket)


def _error(fn) -> tuple:
    """(the Error dict, HTTP status, lower-cased response headers) fn() raises; raises itself when
    the call SUCCEEDS, because real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        meta = exc.response.get("ResponseMetadata", {})
        hdrs = {k.lower(): v for k, v in (meta.get("HTTPHeaders") or {}).items()}
        return err, meta.get("HTTPStatusCode"), hdrs
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
