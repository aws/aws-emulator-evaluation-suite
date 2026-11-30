"""rename-object-keeps-the-last-modified-date-etag-and-checksum."""
from __future__ import annotations

import base64
import time
import zlib
from datetime import datetime

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rename-object-keeps-the-last-modified-date-etag-and-checksum"
GROUP = "directory-buckets"
SERVICES = ["s3"]

# Availability Zone IDs are the same in every account; a directory bucket's name carries one.
_ZONE_BY_REGION = {"us-west-2": "usw2-az1", "us-east-1": "use1-az4"}

_BODY = b"frame-0001 sensor readings\n" * 200


def _control(ctx):
    """An S3 client for bucket-level directory bucket calls, which take no Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _teardown(undo, *not_found):
    """Run ``undo``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _keys(s3, bucket):
    """Every key in ``bucket``, paginated."""
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """RenameObject moves a directory bucket object without rewriting it: the new key keeps the
    source's last-modified date, ETag, checksum and bytes, and the old key no longer resolves.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-buckets-objects-rename.html
    """
    zone = _ZONE_BY_REGION.get(ctx.region)
    assert zone, f"no directory bucket Availability Zone is known for region {ctx.region!r}"
    control = _control(ctx)
    s3 = ctx.client("s3")
    bucket = f"{ctx.unique_name('sim2real-rnm-')}--{zone}--x-s3"
    control.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(_teardown(lambda: control.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    src, dst = "incoming/frame-0001.dat", "archive/frame-0001.dat"
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=dst), "NoSuchKey"))
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=src), "NoSuchKey"))
    s3.put_object(Bucket=bucket, Key=src, Body=_BODY, ChecksumAlgorithm="CRC32")
    before = s3.head_object(Bucket=bucket, Key=src, ChecksumMode="ENABLED")

    # fixed-wait: last-modified has one-second resolution, so a rewrite after this would differ.
    time.sleep(2)
    s3.rename_object(Bucket=bucket, Key=dst, RenameSource=src)

    crc32 = base64.b64encode(zlib.crc32(_BODY).to_bytes(4, "big")).decode()
    assert before["ChecksumCRC32"] == crc32, (
        f"the source reports CRC32 {before['ChecksumCRC32']!r}, its bytes give {crc32!r}"
    )
    assert isinstance(before["LastModified"], datetime), (
        f"the source reports last-modified {before['LastModified']!r}"
    )
    etag = before["ETag"]
    assert len(etag) > 2 and etag[0] == etag[-1] == '"', f"the source reports ETag {etag!r}"
    assert before["ContentLength"] == len(_BODY), (
        f"the source reports {before['ContentLength']} bytes, {len(_BODY)} were written"
    )

    after = s3.head_object(Bucket=bucket, Key=dst, ChecksumMode="ENABLED")
    fields = ("LastModified", "ETag", "ChecksumCRC32", "ContentLength", "StorageClass")
    changed = {f: (before[f], after[f]) for f in fields if before[f] != after[f]}
    assert not changed, f"rename altered the object's metadata (before, after): {changed!r}"
    assert after["StorageClass"] == "EXPRESS_ONEZONE", (
        f"the renamed object reports storage class {after.get('StorageClass')!r}"
    )

    body = s3.get_object(Bucket=bucket, Key=dst)["Body"].read()
    assert body == _BODY, f"the renamed object holds {len(body)} bytes unlike the source's"

    try:
        answer = s3.get_object(Bucket=bucket, Key=src)
    except ClientError as exc:
        gone = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"the old key still answers after the rename: {answer!r}")
    assert gone == ("NoSuchKey", "The specified key does not exist."), (
        f"reading the old key after the rename was answered {gone!r}"
    )

    listed = _keys(s3, bucket)
    assert listed == [dst], f"after the rename the bucket lists {listed!r}, expected only {dst!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
