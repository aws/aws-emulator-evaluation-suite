"""part-number-on-a-noncurrent-single-part-version-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "part-number-on-a-noncurrent-single-part-version-rejected"
GROUP = "multipart-reads"
SERVICES = ["s3"]

_LEAD = 5 * 1024 * 1024
_TRAIL = 777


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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Part 2 of a noncurrent single-part version is refused with 416 InvalidPartNumber, though
    the current multipart version of the same key serves its part 2.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-pnold-")
    key = "ledger.bin"

    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    original = b"original ledger, one request\n" * 40
    older = s3.put_object(Bucket=bucket, Key=key, Body=original)["VersionId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.delete_object(Bucket=bucket, Key=key, VersionId=older), "NoSuchVersion",
    ))

    lead = b"L" * _LEAD
    trail = b"trailing-part:" * (_TRAIL // 14) + b"#" * (_TRAIL % 14)
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload",
    ))
    parts = []
    for n, body in ((1, lead), (2, trail)):
        etag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=n,
                              Body=body)["ETag"]
        parts.append({"PartNumber": n, "ETag": etag})
    newer = s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id,
                                         MultipartUpload={"Parts": parts})["VersionId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.delete_object(Bucket=bucket, Key=key, VersionId=newer), "NoSuchVersion",
    ))
    assert newer != older, "the multipart rewrite reported the older version's id as its own"

    control = s3.get_object(Bucket=bucket, Key=key, VersionId=newer, PartNumber=2)
    served = control["Body"].read()
    assert served == trail, (
        f"part 2 of the current version addressed by its id returned {len(served)} bytes, "
        f"expected the {len(trail)} uploaded as that part"
    )
    assert (control["PartsCount"], control["VersionId"] == newer) == (2, True), (
        f"the version-addressed part read reported PartsCount {control.get('PartsCount')!r}, "
        f"serving the addressed version: {control.get('VersionId') == newer}"
    )

    err = _refusal(lambda: s3.get_object(Bucket=bucket, Key=key, VersionId=older, PartNumber=2))
    got = (err["_status"], err["Code"], err["Message"])
    assert got == (416, "InvalidPartNumber", "The requested partnumber is not satisfiable"), (
        f"part 2 of the noncurrent single-part version answered {got!r}"
    )
    assert (err.get("PartNumberRequested"), err.get("ActualPartCount")) == ("2", "1"), (
        f"the refusal named PartNumberRequested={err.get('PartNumberRequested')!r} and "
        f"ActualPartCount={err.get('ActualPartCount')!r}, expected '2' and the older version's '1'"
    )

    kept = s3.get_object(Bucket=bucket, Key=key, VersionId=older)["Body"].read()
    assert kept == original, (
        f"after the refused read the older version holds {len(kept)} bytes, expected "
        f"{len(original)} unchanged"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
