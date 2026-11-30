"""list-parts-orders-a-later-lower-numbered-part-first-and-shows-its-overwrite."""

from __future__ import annotations

import hashlib
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-parts-orders-a-later-lower-numbered-part-first-and-shows-its-overwrite"
GROUP = "multipart"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Each part written is listed by ListParts in ascending part-number order whatever order it
    was written in, a re-upload replaces that slot's ETag and size, and an aborted upload lists none.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lporder-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_undo(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "ledger/segments.dat"
    upload = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_undo(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload), "NoSuchUpload"
    ))

    def listed() -> list[tuple[int, str, int]]:
        resp = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload)
        return [(p["PartNumber"], p["ETag"], p["Size"]) for p in resp.get("Parts") or []]

    stored: dict[int, bytes] = {}
    for number, body in ((9, b"ninth " * 50), (4, b"fourth " * 30), (9, b"ninth-rewritten " * 90)):
        etag = s3.upload_part(
            Bucket=bucket, Key=key, UploadId=upload, PartNumber=number, Body=body
        )["ETag"]
        digest = f'"{hashlib.md5(body).hexdigest()}"'
        assert etag == digest, f"UploadPart {number} returned ETag {etag!r}, expected {digest!r}"
        stored[number] = body
        want = [(n, f'"{hashlib.md5(b).hexdigest()}"', len(b)) for n, b in sorted(stored.items())]
        _until(listed, want, f"after writing part {number}")

    first = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload, MaxParts=1)
    assert [p["PartNumber"] for p in first.get("Parts") or []] == [4], (
        f"a one-part page must start at part 4; got {first.get('Parts')!r}"
    )
    assert first["IsTruncated"] is True and str(first.get("NextPartNumberMarker")) == "4", (
        f"page one reported IsTruncated={first.get('IsTruncated')!r}, "
        f"NextPartNumberMarker={first.get('NextPartNumberMarker')!r}"
    )

    pending = s3.list_multipart_uploads(Bucket=bucket, Prefix=key).get("Uploads") or []
    assert [u["UploadId"] for u in pending] == [upload], (
        f"ListMultipartUploads listed {len(pending)} upload(s) for the key, expected exactly this one"
    )

    s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload)
    gone = _refusal(lambda: s3.list_parts(Bucket=bucket, Key=key, UploadId=upload))
    assert gone == (
        "NoSuchUpload",
        "The specified upload does not exist. The upload ID may be invalid, or the upload may "
        "have been aborted or completed.",
    ), f"ListParts on the aborted upload returned {gone!r}"


def _until(read, want, when: str, budget_s: float = 30.0) -> None:
    """Read until it returns ``want``; raises quoting the last read once ``budget_s`` passes."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{when}, ListParts listed {got!r}, expected {want!r}")
        time.sleep(1)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success raises instead."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded: {resp.get('Parts')!r}")


def _undo(delete, *gone: str):
    """A cleanup that runs ``delete`` and raises on any error but the resource's not-found codes."""

    def cleanup() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return cleanup


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
