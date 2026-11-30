"""get-object-checksum-mode-outside-enum-rejected."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-object-checksum-mode-outside-enum-rejected"
GROUP = "checksums"
SERVICES = ["s3"]

_PAYLOAD = b"ledger line 0001: opening balance 42.00\n" * 64
_BOGUS_MODE = "DISABLED"


def _fault(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        outcome = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {outcome!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every version and marker in ``bucket``, then the bucket; a missing bucket is done."""
    try:
        pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
        for page in pages:
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetObject refuses a ChecksumMode other than ENABLED, while ENABLED returns the stored SHA-256.

    A reader that silently ignores a misspelt mode would believe checksums were never stored.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ckmode-")
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))

    key = "statements/ledger.txt"
    digest = base64.b64encode(hashlib.sha256(_PAYLOAD).digest()).decode()
    put = s3.put_object(Bucket=bucket, Key=key, Body=_PAYLOAD, ChecksumSHA256=digest)
    assert put.get("ChecksumSHA256") == digest, (
        f"PutObject echoed ChecksumSHA256 {put.get('ChecksumSHA256')!r}, expected {digest!r}"
    )

    # Positive control: the legal mode returns the checksum computed over the uploaded bytes.
    enabled = s3.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    body = enabled["Body"].read()
    assert body == _PAYLOAD, f"GetObject returned {len(body)} bytes, expected {len(_PAYLOAD)}"
    assert enabled.get("ChecksumSHA256") == digest, (
        f"ChecksumMode=ENABLED returned ChecksumSHA256 {enabled.get('ChecksumSHA256')!r}, "
        f"expected {digest!r}"
    )

    got = _fault(lambda: s3.get_object(Bucket=bucket, Key=key, ChecksumMode=_BOGUS_MODE))
    want = ("InvalidRequest", "Value for x-amz-checksum-mode header is invalid.")
    assert got == want, f"ChecksumMode {_BOGUS_MODE!r} answered {got!r}, expected {want!r}"

    # The refusal leaves the object readable, and the legal mode still yields the same checksum.
    again = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    assert again.get("ChecksumSHA256") == digest, (
        f"after the refusal HeadObject reported ChecksumSHA256 {again.get('ChecksumSHA256')!r}, "
        f"expected {digest!r}"
    )
    assert again["ContentLength"] == len(_PAYLOAD), (
        f"after the refusal the object is {again['ContentLength']!r} bytes, expected {len(_PAYLOAD)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
