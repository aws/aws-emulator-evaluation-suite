"""s3-csv-range-starting-at-a-noncurrent-versions-size-rejected-though-satisfiable-on-the-current-object."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = (
    "s3-csv-range-starting-at-a-noncurrent-versions-size-rejected-though-satisfiable-on-the-current-object"
)
GROUP = "csv-object-range"
SERVICES = ["s3"]

_NEWER = b"Name,Age,Country,Email\nJohn,25,US,john@example.com\nJane,30,UK,jane@example.com"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Range is evaluated against the addressed VersionId's own size, not the current object's:
    one starting at its size is 416 InvalidRange on GetObject and HeadObject, even though the
    identical range IS satisfiable against the current, longer object.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-sfx-")
    v1 = _seed(s3, bucket)["VersionId"]
    _seed(s3, bucket, body=_NEWER)
    old_size, new_size = len(_CSV), len(_NEWER)
    assert old_size < new_size - 10, "test setup: the overwrite must be longer than the original"

    resp = s3.get_object(Bucket=bucket, Key=_KEY, VersionId=v1, Range=f"bytes={old_size - 1}-")
    control = (*_read(resp), resp.get("ContentRange"))
    assert control == (206, _CSV[-1:], f"bytes {old_size - 1}-{old_size - 1}/{old_size}"), (
        f"positive control: the noncurrent version's own last byte must be satisfiable; got {control!r}"
    )

    code, status, message = _error(
        lambda: s3.get_object(Bucket=bucket, Key=_KEY, VersionId=v1, Range=f"bytes={old_size}-")
    )
    assert (code, status, message) == ("InvalidRange", 416, "The requested range is not satisfiable"), (
        f"a range starting at the ADDRESSED version's own size must be 416 InvalidRange with S3's "
        f"own message, scoped to that version's size; got {(code, status, message)!r}"
    )

    resp = s3.get_object(Bucket=bucket, Key=_KEY, Range=f"bytes={old_size}-")
    latest = (*_read(resp), resp.get("ContentRange"))
    assert latest == (206, _NEWER[old_size:], f"bytes {old_size}-{new_size - 1}/{new_size}"), (
        f"the IDENTICAL range against the current, longer object must be satisfiable, proving the "
        f"earlier 416 was scoped to the noncurrent version's own size and not a blanket refusal; "
        f"got {latest!r}"
    )

    head_code, head_status, _ = _error(
        lambda: s3.head_object(Bucket=bucket, Key=_KEY, VersionId=v1, Range=f"bytes={old_size}-")
    )
    assert (head_code, head_status) == ("416", 416), (
        f"HeadObject must agree the same range is unsatisfiable against that version, reporting "
        f"the bare status 416 since a HEAD refusal carries no body to parse; got {(head_code, head_status)!r}"
    )


def _error(fn) -> tuple:
    """(AWS error code, HTTP status, message) fn() raises; raises itself when the call SUCCEEDS,
    because real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        meta = exc.response.get("ResponseMetadata", {})
        return exc.response["Error"]["Code"], meta.get("HTTPStatusCode"), exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


#: A header and three rows, no trailing newline.
_CSV = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"
_KEY = "sample.csv"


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


def _estate_bucket(ctx, s3, prefix: str) -> str:
    """The bucket's shape: versioned, SSE-KMS with the AWS managed key, public access
    blocked (the S3 default)."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket,
        Tagging={"TagSet": [{"Key": "project", "Value": "sim2real"}, {"Key": "scope", "Value": "test"}]},
    )
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]},
    )
    return bucket


def _seed(s3, bucket: str, body: bytes = _CSV, **kwargs) -> dict:
    """PutObject the CSV with the Content-Type a .csv upload carries."""
    return s3.put_object(Bucket=bucket, Key=_KEY, Body=body, ContentType="text/csv", **kwargs)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every version and delete marker, then the bucket; a failure
    raises."""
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


def _read(resp: dict) -> tuple:
    """(HTTP status, body bytes) of a GetObject response."""
    return resp["ResponseMetadata"]["HTTPStatusCode"], resp["Body"].read()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
