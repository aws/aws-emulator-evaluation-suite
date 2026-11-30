"""list-multipart-uploads-negative-max-uploads-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-multipart-uploads-negative-max-uploads-rejected"
GROUP = "multipart-listing"
SERVICES = ["s3"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the listing was accepted instead of refused: {answer!r}")


def _drop(s3, bucket: str) -> None:
    """Abort every open upload, then delete the empty bucket."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise


def _page(s3, bucket: str, size: int) -> tuple:
    resp = s3.list_multipart_uploads(Bucket=bucket, MaxUploads=size)
    return (
        resp.get("MaxUploads"),
        resp.get("IsTruncated"),
        [(u["Key"], u["UploadId"]) for u in resp.get("Uploads", [])],
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListMultipartUploads refuses a negative MaxUploads, pages by one at MaxUploads=1, and
    caps a page size above 1,000 at 1,000 rather than refusing it.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpumax-")
    s3.create_bucket(
        Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
    )
    ctx.on_cleanup(lambda b=bucket: _drop(s3, b))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    opened = sorted(
        (key, s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"])
        for key in ("batch/alpha.dat", "batch/omega.dat")
    )

    full = _page(s3, bucket, 1000)
    for _ in range(10):
        if len(full[2]) == 2:
            break
        time.sleep(2)
        full = _page(s3, bucket, 1000)
    assert full == (1000, False, opened), (
        f"MaxUploads=1000 must list both uploads untruncated; got {full[:2]!r} and {len(full[2])} uploads"
    )

    one = _page(s3, bucket, 1)
    assert one == (1, True, opened[:1]), (
        f"MaxUploads=1 must return the first upload by key and mark the page truncated; got {one!r}"
    )

    capped = _page(s3, bucket, 1001)
    assert capped == (1000, False, opened), (
        f"MaxUploads=1001 must be capped to a 1,000-upload page; got {capped[:2]!r}"
    )

    got = _refusal(lambda: s3.list_multipart_uploads(Bucket=bucket, MaxUploads=-1))
    assert got == (
        "InvalidArgument",
        "Argument max-uploads must be an integer between 0 and 2147483647",
    ), f"a negative MaxUploads must be refused with its exact error; got {got!r}"

    after = _page(s3, bucket, 1000)
    assert after == full, f"the uploads changed across the refused listing: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
