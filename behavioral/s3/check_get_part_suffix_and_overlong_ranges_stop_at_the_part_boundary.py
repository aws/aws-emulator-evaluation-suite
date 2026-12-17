"""get-part-suffix-and-overlong-ranges-stop-at-the-part-boundary."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-part-suffix-and-overlong-ranges-stop-at-the-part-boundary"
GROUP = "ranges"
SERVICES = ["s3"]

_HEAD_PART = 5 * 1024 * 1024


def _discard(s3, bucket: str) -> None:
    """Empty the bucket of uploads and objects and delete it; NoSuchBucket counts as done."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for mpu in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=mpu["Key"], UploadId=mpu["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _ranged_part(s3, bucket, key, upload_id, number, spec):
    resp = s3.get_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number, Range=spec)
    return resp["Body"].read(), resp.get("ContentRange")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPart resolves a suffix range and a range running past the part's end within that part,
    never reaching into the next part, while GetObject's same range continues into it.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-gpclamp-")
    where = {}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _discard(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "media/segment-set.bin"
    head = bytes((i * 31 + 11) % 256 for i in range(_HEAD_PART))
    rest = b"closing-segment:" + bytes(range(64)) * 8
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    tags_out = [
        s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=n, Body=b)["ETag"]
        for n, b in ((1, head), (2, rest))
    ]
    s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload={
        "Parts": [{"PartNumber": 1, "ETag": tags_out[0]}, {"PartNumber": 2, "ETag": tags_out[1]}]})

    body, crange = _ranged_part(s3, bucket, key, upload_id, 1, "bytes=-16")
    assert body == head[-16:], f"suffix bytes=-16 of part 1 returned {body!r}, expected {head[-16:]!r}"
    want = f"bytes {_HEAD_PART - 16}-{_HEAD_PART - 1}/{_HEAD_PART}"
    assert crange == want, f"suffix range ContentRange {crange!r}, expected {want!r}"

    overlong = f"bytes={_HEAD_PART - 6}-{_HEAD_PART + 99}"
    body, crange = _ranged_part(s3, bucket, key, upload_id, 1, overlong)
    assert body == head[-6:], (
        f"{overlong} on part 1 returned {len(body)} bytes {body[:24]!r}, expected only its last 6"
    )
    want = f"bytes {_HEAD_PART - 6}-{_HEAD_PART - 1}/{_HEAD_PART}"
    assert crange == want, f"overlong range ContentRange {crange!r}, expected {want!r}"

    body, crange = _ranged_part(s3, bucket, key, upload_id, 2, f"bytes=-{len(rest) - 4}")
    assert body == rest[4:], f"suffix range on part 2 returned {body[:24]!r}..., expected {rest[4:24]!r}..."
    want = f"bytes 4-{len(rest) - 1}/{len(rest)}"
    assert crange == want, f"part 2 suffix ContentRange {crange!r}, expected {want!r}"

    obj = s3.get_object(Bucket=bucket, Key=key, Range=overlong)
    across = obj["Body"].read()
    total = _HEAD_PART + len(rest)
    assert across == head[-6:] + rest[:100], (
        f"GetObject {overlong} returned {len(across)} bytes, expected 6 of part 1 and 100 of part 2"
    )
    want = f"bytes {_HEAD_PART - 6}-{_HEAD_PART + 99}/{total}"
    assert obj.get("ContentRange") == want, (
        f"GetObject ContentRange {obj.get('ContentRange')!r}, expected {want!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
