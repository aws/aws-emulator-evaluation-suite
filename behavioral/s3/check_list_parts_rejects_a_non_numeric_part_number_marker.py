"""list-parts-rejects-a-non-numeric-part-number-marker."""

from __future__ import annotations

import hashlib

from behavioral_harness import tags
from botocore.config import Config
from botocore.exceptions import ClientError

CHECK = "list-parts-rejects-a-non-numeric-part-number-marker"
GROUP = "multipart"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListParts refuses a part-number-marker that is not a part number, and the upload's parts are
    unchanged; a numeric marker no response issued still resumes after that number.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListParts.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lpmark-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_undo(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "staged/archive.bin"
    upload = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_undo(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload), "NoSuchUpload"
    ))

    bodies = {2: b"second-slot " * 40, 5: b"fifth-slot " * 70}
    for number, body in bodies.items():
        s3.upload_part(Bucket=bucket, Key=key, UploadId=upload, PartNumber=number, Body=body)
    want = [(n, f'"{hashlib.md5(b).hexdigest()}"', len(b)) for n, b in sorted(bodies.items())]

    def listing(client=s3, **extra) -> dict:
        return client.list_parts(Bucket=bucket, Key=key, UploadId=upload, **extra)

    before = _rows(listing())
    assert before == want, f"ListParts before the refusal listed {before!r}, expected {want!r}"

    resumed = listing(PartNumberMarker=3)
    assert _rows(resumed) == want[1:], (
        f"marker 3, which no response issued, must resume after part 3 and list only part 5; "
        f"got {_rows(resumed)!r}"
    )
    assert str(resumed.get("PartNumberMarker")) == "3", (
        f"the response echoed PartNumberMarker={resumed.get('PartNumberMarker')!r}, expected '3'"
    )

    # The SDK types the marker as an integer; the wire carries any string, so validation is off.
    raw = ctx.client("s3", config=Config(parameter_validation=False))
    refused = _refusal(lambda: listing(raw, PartNumberMarker="second"))
    assert refused == (
        "InvalidArgument", 400, "Provided part-number-marker not an integer or within integer range"
    ), (
        f"a non-numeric part-number-marker returned {refused!r}"
    )

    after = _rows(listing())
    assert after == want, f"the refused listing changed the upload's parts to {after!r}"

    again = listing(PartNumberMarker=2)
    assert _rows(again) == want[1:], (
        f"after the refusal, marker 2 must list only part 5; got {_rows(again)!r}"
    )


def _rows(resp: dict) -> list[tuple[int, str, int]]:
    """(PartNumber, ETag, Size) of each listed part, in the order the response gave them."""
    return [(p["PartNumber"], p["ETag"], p["Size"]) for p in resp.get("Parts") or []]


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
    raise AssertionError(f"the listing was accepted, listing {_rows(resp)!r}")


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
