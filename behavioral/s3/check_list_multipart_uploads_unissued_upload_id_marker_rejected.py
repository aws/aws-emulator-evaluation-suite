"""list-multipart-uploads-unissued-upload-id-marker-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-multipart-uploads-unissued-upload-id-marker-rejected"
GROUP = "multipart"
SERVICES = ["s3"]

_KEYS = ("ledger/one.dat", "ledger/two.dat", "ledger/zed.dat")
_FORGED = "made-up-marker-value"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListMultipartUploads refuses an upload-id-marker that no upload in the bucket carries, and
    the in-progress uploads are unchanged; the marker S3 issued still resumes after its upload.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListMultipartUploads.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpumark-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    ids = {}
    for key in _KEYS:
        upload = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
        ctx.on_cleanup(_teardown(
            lambda k=key, u=upload: s3.abort_multipart_upload(Bucket=bucket, Key=k, UploadId=u),
            "NoSuchUpload",
        ))
        ids[key] = upload
    want = [(k, ids[k]) for k in _KEYS]

    before = _await_listing(s3, bucket, want)
    assert before == want, f"the uploads listed as {before!r}, expected {want!r}"

    middle = _KEYS[1]
    resumed = s3.list_multipart_uploads(Bucket=bucket, KeyMarker=middle,
                                        UploadIdMarker=ids[middle])
    assert _pairs(resumed) == want[2:], (
        f"the issued marker pair for {middle!r} must resume at the next key; "
        f"got {_pairs(resumed)!r}"
    )

    refused = _refusal(lambda: s3.list_multipart_uploads(
        Bucket=bucket, KeyMarker=middle, UploadIdMarker=_FORGED))
    assert refused == ("InvalidArgument", 400, "Invalid uploadId marker"), (
        f"an upload-id-marker no upload carries returned {refused!r}"
    )

    after = _pairs(s3.list_multipart_uploads(Bucket=bucket))
    assert after == want, f"after the refusal the uploads listed as {after!r}, expected {want!r}"


def _pairs(resp: dict) -> list[tuple[str, str]]:
    """(Key, UploadId) of each listed upload, in the order the response gave them."""
    return [(u["Key"], u["UploadId"]) for u in resp.get("Uploads") or []]


def _await_listing(s3, bucket: str, want: list, budget_s: float = 30.0) -> list:
    """The upload listing, polled until it holds ``want``; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _pairs(s3.list_multipart_uploads(Bucket=bucket))
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s}s the uploads listed as {got!r}, not {want!r}")
        time.sleep(1)


def _refusal(call) -> tuple[str, int, str]:
    """(code, HTTP status, message) of the error ``call`` raises; a success raises instead."""
    try:
        resp = call()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Message"],
        )
    raise AssertionError(
        f"the listing was accepted: uploads {[u['Key'] for u in resp.get('Uploads') or []]!r}, "
        f"truncated {resp.get('IsTruncated')!r}"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any error but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
