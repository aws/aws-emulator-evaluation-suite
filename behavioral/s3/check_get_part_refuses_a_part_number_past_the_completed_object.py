"""get-part-refuses-a-part-number-past-the-completed-object."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-part-refuses-a-part-number-past-the-completed-object"
GROUP = "get-part"
SERVICES = ["s3"]

_MIN_PART = 5 * 1024 * 1024  # every part but the last must be at least 5 MiB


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


def _refusal(fn) -> tuple[str, str, dict]:
    """The error code, message and error body ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), err
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """After a two-part upload completes, GetPart for part 3 is refused as NoSuchPart naming the
    upload and part, while part 2 still serves its bytes; an aborted upload answers NoSuchUpload.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-gpno-")
    key = "two-parts.bin"
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    first, second = b"a" * _MIN_PART, b"tail of the object"
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload",
    ))
    etags = [
        s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=n, Body=b)["ETag"]
        for n, b in ((1, first), (2, second))
    ]
    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": n, "ETag": e} for n, e in enumerate(etags, 1)]},
    )
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    control = s3.get_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=2)
    data = control["Body"].read()
    assert data == second, f"part 2 returned {data!r}, expected {second!r}"

    code, message, err = _refusal(
        lambda: s3.get_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=3)
    )
    assert code == "NoSuchPart", f"part 3 of a two-part object gave {code!r}"
    assert message == "The specified part does not exist.", f"NoSuchPart message was {message!r}"
    assert err.get("UploadId") == upload_id, "the NoSuchPart error did not name the upload id"
    assert err.get("PartNumber") == "3", f"the NoSuchPart error named part {err.get('PartNumber')!r}"

    again = s3.get_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=2)["Body"].read()
    assert again == second, "part 2 stopped serving its bytes after the refused read"

    dropped_key = "dropped.bin"
    dropped = s3.create_multipart_upload(Bucket=bucket, Key=dropped_key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=dropped_key, UploadId=dropped),
        "NoSuchUpload",
    ))
    s3.upload_part(Bucket=bucket, Key=dropped_key, UploadId=dropped, PartNumber=1, Body=second)
    s3.abort_multipart_upload(Bucket=bucket, Key=dropped_key, UploadId=dropped)
    code, message, _ = _refusal(
        lambda: s3.get_part(Bucket=bucket, Key=dropped_key, UploadId=dropped, PartNumber=1)
    )
    assert code == "NoSuchUpload", f"GetPart on an aborted upload gave {code!r}"
    assert message == ("The specified upload does not exist. The upload ID may be invalid, "
                       "or the upload may have been aborted or deleted."), (
        f"NoSuchUpload message was {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
