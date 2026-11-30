"""part-number-reads-of-a-sparsely-numbered-multipart-object."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "part-number-reads-of-a-sparsely-numbered-multipart-object"
GROUP = "multipart"
SERVICES = ["s3"]

_FIRST = 5 * 1024 * 1024
_SECOND = 2049
_NUMBERS = (3, 7)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An object completed from parts numbered 3 and 7 serves them as parts 1 and 2, in order,
    through PartNumber reads, and the upload's own numbers past the part count are refused.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-sparseparts-")
    key = "sparse/parts.bin"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    first = bytes((i * 13 + 5) % 256 for i in range(_FIRST))
    second = (hashlib.sha256(b"seven").hexdigest().encode() * 65)[:_SECOND]
    total = _FIRST + _SECOND

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload", "NoSuchBucket"))
    parts = []
    for number, chunk in zip(_NUMBERS, (first, second)):
        etag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id,
                              PartNumber=number, Body=chunk)["ETag"]
        parts.append({"PartNumber": number, "ETag": etag})
    s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id,
                                 MultipartUpload={"Parts": parts})

    head = s3.head_object(Bucket=bucket, Key=key, PartNumber=1)
    assert head.get("PartsCount") == 2, f"HEAD of part 1 reported PartsCount {head.get('PartsCount')!r}"
    assert head["ContentLength"] == _FIRST, (
        f"HEAD of part 1 reported {head['ContentLength']} bytes, expected the part uploaded as "
        f"{_NUMBERS[0]} ({_FIRST})")

    early = s3.get_object(Bucket=bucket, Key=key, PartNumber=1)
    assert early["ResponseMetadata"]["HTTPStatusCode"] == 206, (
        f"GET of part 1 answered {early['ResponseMetadata']['HTTPStatusCode']}, expected 206")
    assert early.get("ContentRange") == f"bytes 0-{_FIRST - 1}/{total}", (
        f"GET of part 1 had Content-Range {early.get('ContentRange')!r}")
    assert hashlib.sha256(early["Body"].read()).digest() == hashlib.sha256(first).digest(), (
        f"GET of part 1 did not return the bytes uploaded as part {_NUMBERS[0]}")

    whole = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert whole == first + second, (
        f"the whole object ({len(whole)} bytes) is not the part uploaded as {_NUMBERS[0]} "
        f"followed by the part uploaded as {_NUMBERS[1]}")

    late =s3.get_object(Bucket=bucket, Key=key, PartNumber=2)
    assert late["ResponseMetadata"]["HTTPStatusCode"] == 206, (
        f"GET of part 2 answered {late['ResponseMetadata']['HTTPStatusCode']}, expected 206")
    assert late.get("ContentRange") == f"bytes {_FIRST}-{total - 1}/{total}", (
        f"GET of part 2 had Content-Range {late.get('ContentRange')!r}")
    assert late["Body"].read() == second, (
        f"GET of part 2 did not return the bytes uploaded as part {_NUMBERS[1]}")

    for uploaded in _NUMBERS:
        got = _refusal(lambda n=uploaded: s3.get_object(Bucket=bucket, Key=key, PartNumber=n))
        want = ("InvalidPartNumber", "The requested partnumber is not satisfiable")
        assert got == want, (
            f"GET of part {uploaded}, past the object's two parts, gave {got!r}, expected {want!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
