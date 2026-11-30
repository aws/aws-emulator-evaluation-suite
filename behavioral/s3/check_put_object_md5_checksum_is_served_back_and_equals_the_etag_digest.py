"""put-object-md5-checksum-is-served-back-and-equals-the-etag-digest."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-md5-checksum-is-served-back-and-equals-the-etag-digest"
GROUP = "checksums"
SERVICES = ["s3"]

_LEDGER = b"".join(f"entry {i:04d}: credit {i * 7 % 300} units\n".encode() for i in range(160))
_REWRITE = b"replacement ledger, single line\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _md5_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.md5(data).digest()).decode()


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-md5echo-")
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    return name


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """An object written with an x-amz-checksum-md5 digest keeps it as its FULL_OBJECT MD5 checksum
    on HEAD, GET, GetObjectAttributes and listing, its bytes hash to the ETag, and an overwrite
    without that digest drops it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    key = "books/ledger.txt"
    want = _md5_b64(_LEDGER)

    put = s3.put_object(Bucket=bucket, Key=key, Body=_LEDGER, ChecksumMD5=want)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))
    assert put.get("ChecksumMD5") == want, (
        f"PutObject answered ChecksumMD5 {put.get('ChecksumMD5')!r}, expected {want!r}")

    head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    assert (head.get("ChecksumMD5"), head.get("ChecksumType")) == (want, "FULL_OBJECT"), (
        f"HeadObject reported ChecksumMD5 {head.get('ChecksumMD5')!r} with ChecksumType "
        f"{head.get('ChecksumType')!r}, expected {want!r} and 'FULL_OBJECT'")
    etag_hex = head["ETag"].strip('"')
    assert base64.b64decode(head["ChecksumMD5"]).hex() == etag_hex, (
        f"the stored MD5 checksum decodes to {base64.b64decode(head['ChecksumMD5']).hex()!r}, "
        f"but the single-part ETag is {etag_hex!r}")

    got = s3.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    body = got["Body"].read()
    assert body == _LEDGER, f"GetObject returned {len(body)} bytes that differ from the {len(_LEDGER)} written"
    assert got.get("ChecksumMD5") == want, (
        f"GetObject with ChecksumMode ENABLED reported ChecksumMD5 {got.get('ChecksumMD5')!r}, expected {want!r}")

    attrs = s3.get_object_attributes(
        Bucket=bucket, Key=key, ObjectAttributes=["Checksum", "ETag", "ObjectSize"])
    assert attrs["Checksum"].get("ChecksumMD5") == want, (
        f"GetObjectAttributes Checksum is {attrs['Checksum']!r}, expected ChecksumMD5 {want!r}")
    assert (attrs["ETag"].strip('"'), attrs["ObjectSize"]) == (hashlib.md5(_LEDGER).hexdigest(), len(_LEDGER)), (
        f"GetObjectAttributes reported ETag {attrs['ETag']!r} and size {attrs['ObjectSize']!r}")

    listed = s3.list_objects_v2(Bucket=bucket, Prefix=key)["Contents"]
    assert [(o["Key"], o.get("ChecksumAlgorithm"), o.get("ChecksumType")) for o in listed] == [
        (key, ["MD5"], "FULL_OBJECT")], f"ListObjectsV2 described the object as {listed!r}"

    s3.put_object(Bucket=bucket, Key=key, Body=_REWRITE, ChecksumAlgorithm="SHA256")
    after = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    sha = base64.b64encode(hashlib.sha256(_REWRITE).digest()).decode()
    assert (after.get("ChecksumMD5"), after.get("ChecksumSHA256")) == (None, sha), (
        f"after an overwrite with SHA256 the object reports ChecksumMD5 {after.get('ChecksumMD5')!r} "
        f"and ChecksumSHA256 {after.get('ChecksumSHA256')!r}, expected no MD5 and {sha!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
