"""complete-multipart-with-a-subset-of-parts-discards-the-unlisted-part."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-with-a-subset-of-parts-discards-the-unlisted-part"
GROUP = "multipart"
SERVICES = ["s3"]

_HEAD = 5 * 1024 * 1024
_MIDDLE = 777
_TAIL = 1201


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Completing an upload with parts 1 and 3 of the three it holds builds the object from
    those two alone: part 2's bytes appear nowhere in it and the upload no longer lists.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-subsetmpu-")
    key = "subset/assembled.bin"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    head_part = bytes((i * 31 + 3) % 256 for i in range(_HEAD))
    middle = (b"MIDDLE-PART-NOT-LISTED|" * 40)[:_MIDDLE]
    tail = (hashlib.sha256(b"tail-part").hexdigest().encode() * 20)[:_TAIL]

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload", "NoSuchBucket"))
    etags = {}
    for number, chunk in ((1, head_part), (2, middle), (3, tail)):
        etags[number] = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id,
                                       PartNumber=number, Body=chunk)["ETag"]
    held = [p["PartNumber"] for p in s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)["Parts"]]
    assert held == [1, 2, 3], f"the open upload lists parts {held!r}, expected [1, 2, 3]"

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": n, "ETag": etags[n]} for n in (1, 3)]})

    obj = s3.get_object(Bucket=bucket, Key=key)
    body = obj["Body"].read()
    assert obj["ContentLength"] == _HEAD + _TAIL, (
        f"the object is {obj['ContentLength']} bytes, expected parts 1 and 3 only ({_HEAD + _TAIL})")
    assert body == head_part + tail, f"the object's {len(body)} bytes are not part 1 followed by part 3"
    assert middle[:23] not in body, "the unlisted part 2's bytes appear in the completed object"

    parts = s3.head_object(Bucket=bucket, Key=key, PartNumber=1).get("PartsCount")
    assert parts == 2, f"the completed object reports PartsCount {parts!r}, expected 2"

    open_ids = [
        up["UploadId"]
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=key)
        for up in page.get("Uploads", [])
    ]
    assert upload_id not in open_ids, (
        f"the completed upload still lists among {len(open_ids)} open upload(s) under the key")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
