"""part-number-read-follows-the-addressed-object-version."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "part-number-read-follows-the-addressed-object-version"
GROUP = "multipart-reads"
SERVICES = ["s3"]

_HEAD_PART = 5 * 1024 * 1024
_TAIL_PART = 1500


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> dict:
    """The error ``fn`` raises with its HTTP status; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = dict(exc.response["Error"])
        err["_status"] = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err
    raise AssertionError(f"expected the read to be refused, but it succeeded: {result!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A part-number read is resolved against the version it addresses: a noncurrent multipart
    version still serves its second part, while the current single-part version has none.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-pnver-")
    key = "report.bin"

    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    head_part = b"h" * _HEAD_PART
    tail_part = b"tail-of-the-first-version." * (_TAIL_PART // 26) + b"!" * (_TAIL_PART % 26)
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload",
    ))
    parts = []
    for n, body in ((1, head_part), (2, tail_part)):
        etag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=n,
                              Body=body)["ETag"]
        parts.append({"PartNumber": n, "ETag": etag})
    first = s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id,
                                         MultipartUpload={"Parts": parts})["VersionId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.delete_object(Bucket=bucket, Key=key, VersionId=first), "NoSuchVersion",
    ))

    rewrite = b"second version, written in one request\n"
    second = s3.put_object(Bucket=bucket, Key=key, Body=rewrite)["VersionId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.delete_object(Bucket=bucket, Key=key, VersionId=second), "NoSuchVersion",
    ))
    assert second != first, "the rewrite reported the multipart version's id as its own"

    old = s3.get_object(Bucket=bucket, Key=key, VersionId=first, PartNumber=2)
    data = old["Body"].read()
    assert data == tail_part, (
        f"part 2 of the noncurrent version returned {len(data)} bytes starting {data[:30]!r}, "
        f"expected the {len(tail_part)} bytes uploaded as that part"
    )
    assert (old["PartsCount"], old["VersionId"]) == (2, first), (
        f"the noncurrent part read reported PartsCount {old.get('PartsCount')!r} and "
        f"{'the addressed' if old.get('VersionId') == first else 'another'} version id"
    )
    total = _HEAD_PART + _TAIL_PART
    assert old["ContentRange"] == f"bytes {_HEAD_PART}-{total - 1}/{total}", (
        f"the noncurrent part read had Content-Range {old.get('ContentRange')!r}, "
        f"expected 'bytes {_HEAD_PART}-{total - 1}/{total}'"
    )

    current = s3.get_object(Bucket=bucket, Key=key, PartNumber=1)
    served = current["Body"].read()
    assert served == rewrite, (
        f"part 1 of the current version returned {served[:40]!r}, expected the whole rewrite"
    )
    assert current["VersionId"] == second, "the current part read reported another version id"
    # PartsCount is returned only for an object uploaded as a multipart upload.
    assert "PartsCount" not in current, (
        f"the single-part current version reported PartsCount {current['PartsCount']!r}"
    )

    err = _refusal(lambda: s3.get_object(Bucket=bucket, Key=key, PartNumber=2))
    got = (err["_status"], err["Code"], err["Message"])
    assert got == (416, "InvalidPartNumber", "The requested partnumber is not satisfiable"), (
        f"part 2 of the single-part current version answered {got!r}"
    )
    assert err.get("ActualPartCount") == "1", (
        f"the refusal counted {err.get('ActualPartCount')!r} parts, expected the current '1'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
