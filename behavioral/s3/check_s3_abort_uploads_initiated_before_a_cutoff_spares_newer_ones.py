"""s3-abort-uploads-initiated-before-a-cutoff-spares-newer-ones."""
from __future__ import annotations

import email.utils
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-abort-uploads-initiated-before-a-cutoff-spares-newer-ones"
GROUP = "multipart"
SERVICES = ["s3"]

#: Upper bound on any single wait in this check (listing convergence, the server clock passing a
#: second boundary).
_WAIT_CAP_S = 60.0

_PREFIX = "staged/"
_GONE = (
    "NoSuchUpload",
    "The specified upload does not exist. The upload ID may be invalid, or the upload may have "
    "been aborted or completed.",
)


def _bucket(ctx, s3) -> str:
    """A new bucket whose teardown aborts any open upload and removes every object first."""
    name = ctx.unique_name("sim2real-mpcut-")
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda: _clear_and_delete(s3, name))
    return name


def _clear_and_delete(s3, name: str) -> None:
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=name):
            for up in page.get("Uploads") or []:
                try:
                    s3.abort_multipart_upload(Bucket=name, Key=up["Key"], UploadId=up["UploadId"])
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "NoSuchUpload":
                        raise
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents") or []]
            if keys:
                errors = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise RuntimeError(f"{len(errors)} object(s) not deleted: {errors[:3]!r}")
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _cap(ctx) -> float:
    return min(_WAIT_CAP_S, max(5.0, (ctx.time_left() or _WAIT_CAP_S) - 60.0))


def _open_uploads(s3, bucket: str) -> dict:
    """UploadId -> (Key, Initiated) for every open upload under the staging prefix."""
    found = {}
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=_PREFIX):
        for up in page.get("Uploads") or []:
            found[up["UploadId"]] = (up["Key"], up["Initiated"])
    return found


def _listed(ctx, s3, bucket: str, want_ids: set) -> dict:
    """Poll the listing until its upload ids are exactly ``want_ids``."""
    budget = _cap(ctx)
    deadline = time.monotonic() + budget
    while True:
        seen = _open_uploads(s3, bucket)
        if set(seen) == want_ids:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"listed upload ids {sorted(seen)!r} never became {sorted(want_ids)!r}")
        time.sleep(1.0)


def _server_time_after(ctx, s3, bucket: str, instant) -> None:
    """Wait until S3's own Date header is later than ``instant``, so the next upload starts after it."""
    budget = _cap(ctx)
    deadline = time.monotonic() + budget
    while True:
        date = s3.head_bucket(Bucket=bucket)["ResponseMetadata"]["HTTPHeaders"]["date"]
        if email.utils.parsedate_to_datetime(date) > instant:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the server Date {date!r} never passed {instant!r}")
        time.sleep(0.5)


def _refusal(fn) -> tuple[str, str]:
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded but the upload was aborted: {out!r}")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Aborting the uploads ListMultipartUploads shows as initiated before a cutoff ends only those:
    the older upload refuses parts, and the newer one still completes with its bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/abort-mpu.html
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)

    older = s3.create_multipart_upload(Bucket=bucket, Key=f"{_PREFIX}older")["UploadId"]
    s3.upload_part(Bucket=bucket, Key=f"{_PREFIX}older", UploadId=older, PartNumber=1, Body=b"o" * 64)
    older_at = _listed(ctx, s3, bucket, {older})[older][1]

    _server_time_after(ctx, s3, bucket, older_at)
    newer = s3.create_multipart_upload(Bucket=bucket, Key=f"{_PREFIX}newer")["UploadId"]
    listing = _listed(ctx, s3, bucket, {older, newer})
    cutoff = listing[newer][1]
    assert listing[older][1] < cutoff, (
        f"the older upload's Initiated {listing[older][1]!r} is not before the newer one's {cutoff!r}"
    )

    stale = {uid: key for uid, (key, at) in listing.items() if at < cutoff}
    assert stale == {older: f"{_PREFIX}older"}, f"uploads initiated before the cutoff: {stale!r}"
    for uid, key in stale.items():
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=uid)

    remaining = _listed(ctx, s3, bucket, {newer})
    assert remaining[newer][0] == f"{_PREFIX}newer", f"the surviving upload is {remaining!r}"

    got = _refusal(lambda: s3.upload_part(Bucket=bucket, Key=f"{_PREFIX}older", UploadId=older,
                                          PartNumber=2, Body=b"o"))
    assert got == _GONE, f"a part sent to the aborted upload answered {got!r}"
    got = _refusal(lambda: s3.list_parts(Bucket=bucket, Key=f"{_PREFIX}older", UploadId=older))
    assert got == _GONE, f"listing parts of the aborted upload answered {got!r}"

    body = b"n" * 128
    etag = s3.upload_part(Bucket=bucket, Key=f"{_PREFIX}newer", UploadId=newer, PartNumber=1,
                          Body=body)["ETag"]
    s3.complete_multipart_upload(Bucket=bucket, Key=f"{_PREFIX}newer", UploadId=newer,
                                 MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]})
    read = s3.get_object(Bucket=bucket, Key=f"{_PREFIX}newer")["Body"].read()
    assert read == body, f"the completed newer upload reads back {len(read)} bytes, not {len(body)}"

    keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix=_PREFIX).get("Contents") or []]
    assert keys == [f"{_PREFIX}newer"], f"objects under the staging prefix: {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
