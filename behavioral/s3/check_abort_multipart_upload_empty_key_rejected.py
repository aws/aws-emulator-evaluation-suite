"""abort-multipart-upload-empty-key-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "abort-multipart-upload-empty-key-rejected"
GROUP = "multipart-abort"
SERVICES = ["s3"]

# The shortest key the model admits; the empty key is one character short of it.
_SHORTEST = "k"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the abort was accepted instead of refused: {answer!r}")


def _empty_and_drop(s3, bucket: str) -> None:
    """Abort every open upload, delete every object version, then delete the bucket."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise


def _part_numbers(s3, bucket: str, key: str, upload_id: str) -> list[int]:
    parts = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id).get("Parts", [])
    return [p["PartNumber"] for p in parts]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """AbortMultipartUpload needs a key of at least one character: an empty key is refused and
    the upload keeps its part, while the same abort under the one-character key ends it.
    """
    s3 = ctx.client("s3")
    # The SDK refuses an empty key before sending; the service's own answer is what is graded.
    raw = ctx.client("s3", config=Config(parameter_validation=False))
    bucket = ctx.unique_name("sim2real-mpuabort-")
    s3.create_bucket(
        Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
    )
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop(s3, b))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    # A stored object keeps the bucket non-empty whatever the empty-key request is taken for.
    s3.put_object(Bucket=bucket, Key="anchor.txt", Body=b"anchor")

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=_SHORTEST)["UploadId"]
    s3.upload_part(
        Bucket=bucket, Key=_SHORTEST, UploadId=upload_id, PartNumber=1, Body=b"p" * 1024
    )
    assert _part_numbers(s3, bucket, _SHORTEST, upload_id) == [1], "the uploaded part is not listed"

    got = _refusal(lambda: raw.abort_multipart_upload(Bucket=bucket, Key="", UploadId=upload_id))
    assert got == ("InvalidRequest", "A key must be specified"), (
        f"an abort with an empty key must be refused with its exact error; got {got!r}"
    )

    assert _part_numbers(s3, bucket, _SHORTEST, upload_id) == [1], (
        "the refused abort removed the upload's part"
    )
    anchor = s3.get_object(Bucket=bucket, Key="anchor.txt")["Body"].read()
    assert anchor == b"anchor", f"the bucket's object changed after the refused abort: {anchor!r}"

    s3.abort_multipart_upload(Bucket=bucket, Key=_SHORTEST, UploadId=upload_id)
    gone = _refusal(lambda: s3.list_parts(Bucket=bucket, Key=_SHORTEST, UploadId=upload_id))
    assert gone == (
        "NoSuchUpload",
        "The specified upload does not exist. The upload ID may be invalid, "
        "or the upload may have been aborted or completed.",
    ), f"the upload aborted under its one-character key is still readable: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
