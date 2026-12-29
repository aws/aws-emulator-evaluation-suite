"""object-retention-put-with-a-crc32-of-other-bytes-rejected."""
from __future__ import annotations

import base64
import datetime
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-retention-put-with-a-crc32-of-other-bytes-rejected"
GROUP = "request-checksums"
SERVICES = ["s3"]

_CRC_HEADER = "x-amz-checksum-crc32"
_OTHER_BYTES = b"<Retention><Mode>GOVERNANCE</Mode></Retention>"


def _crc32_header(data: bytes) -> str:
    return base64.b64encode(zlib.crc32(data).to_bytes(4, "big")).decode("ascii")


def _misstate_crc32(request, **_):
    """Send the CRC32 of unrelated bytes in place of the one the SDK computed over the body."""
    if _CRC_HEADER not in request.headers:
        raise AssertionError(f"PutObjectRetention carried no {_CRC_HEADER} header")
    body = request.body if isinstance(request.body, bytes) else request.body.encode()
    assert _crc32_header(body) != _crc32_header(_OTHER_BYTES), "the CRC32s collide"
    del request.headers[_CRC_HEADER]
    request.headers[_CRC_HEADER] = _crc32_header(_OTHER_BYTES)


def _refusal(call) -> tuple:
    """``(code, message, status)`` from the ClientError ``call`` raises, or AssertionError."""
    try:
        got = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected a refusal, got a success: {got!r}")


def _purge_locked_bucket(s3, bucket: str) -> None:
    """Delete each version past its GOVERNANCE retention, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"],
                                 BypassGovernanceRetention=True)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PutObjectRetention body whose CRC32 header covers other bytes is refused with BadDigest
    and sets no retention; the true CRC32 sets GOVERNANCE retention that refuses a plain delete.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectRetention.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-retcrc-").lower()
    create = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _purge_locked_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "invoices/2031-04.pdf"
    put = s3.put_object(Bucket=bucket, Key=key, Body=b"%PDF-1.7 invoice 2031-04")
    version = put["VersionId"]
    assert isinstance(version, str) and version not in ("", "null"), (
        f"the lock-enabled bucket answered VersionId {version!r}"
    )
    until = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)).replace(
        microsecond=0)
    retention = {"Mode": "GOVERNANCE", "RetainUntilDate": until}

    hook = "before-sign.s3.PutObjectRetention"
    s3.meta.events.register(hook, _misstate_crc32)
    try:
        got = _refusal(lambda: s3.put_object_retention(
            Bucket=bucket, Key=key, VersionId=version, Retention=retention,
            ChecksumAlgorithm="CRC32",
        ))
    finally:
        s3.meta.events.unregister(hook, _misstate_crc32)
    want = ("BadDigest", "The CRC32 you specified did not match the calculated checksum.", 400)
    assert got == want, f"retention sent with a CRC32 of other bytes answered {got!r}, want {want!r}"

    absent = _refusal(lambda: s3.get_object_retention(Bucket=bucket, Key=key, VersionId=version))
    expect = ("NoSuchObjectLockConfiguration",
              "The specified object does not have a ObjectLock configuration", 404)
    assert absent == expect, f"after the refusal GetObjectRetention answered {absent!r}, want {expect!r}"
    freed = s3.head_object(Bucket=bucket, Key=key, VersionId=version)
    assert "ObjectLockMode" not in freed, (
        f"the refused retention still shows on HeadObject as {freed.get('ObjectLockMode')!r}"
    )

    s3.put_object_retention(
        Bucket=bucket, Key=key, VersionId=version, Retention=retention, ChecksumAlgorithm="CRC32",
    )
    stored = s3.get_object_retention(Bucket=bucket, Key=key, VersionId=version)["Retention"]
    assert stored.get("Mode") == "GOVERNANCE", f"GetObjectRetention reads Mode {stored.get('Mode')!r}"
    assert stored.get("RetainUntilDate") == until, (
        f"GetObjectRetention reads RetainUntilDate {stored.get('RetainUntilDate')!r}, sent {until!r}"
    )

    denied = _refusal(lambda: s3.delete_object(Bucket=bucket, Key=key, VersionId=version))
    locked = ("AccessDenied", "Access Denied because object protected by object lock.", 403)
    assert denied == locked, f"deleting the retained version answered {denied!r}, want {locked!r}"
    still = s3.get_object(Bucket=bucket, Key=key, VersionId=version)["Body"].read()
    assert still == b"%PDF-1.7 invoice 2031-04", f"the retained version reads {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
