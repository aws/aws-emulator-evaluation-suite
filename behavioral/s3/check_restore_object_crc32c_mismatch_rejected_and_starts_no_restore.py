"""restore-object-crc32c-mismatch-rejected-and-starts-no-restore."""
from __future__ import annotations

import base64

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-object-crc32c-mismatch-rejected-and-starts-no-restore"
GROUP = "request-checksums"
SERVICES = ["s3"]

_CRC_HEADER = "x-amz-checksum-crc32c"
_RESTORE = {"Days": 1, "GlacierJobParameters": {"Tier": "Bulk"}}


def _corrupt_crc32c(request, **_):
    """Swap the CRC32C header for its complement so it cannot match the restore request body."""
    sent = request.headers.get(_CRC_HEADER)
    if sent is None:
        raise AssertionError(f"RestoreObject was sent without a {_CRC_HEADER} header")
    flipped = (int.from_bytes(base64.b64decode(sent), "big") ^ 0xFFFFFFFF).to_bytes(4, "big")
    del request.headers[_CRC_HEADER]
    request.headers[_CRC_HEADER] = base64.b64encode(flipped).decode()


def _code_and_message(fn) -> tuple[str, str]:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to fail but returned {result!r}")


def _delete_everything(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """RestoreObject on a GLACIER object whose CRC32C does not match its body is refused with
    BadDigest and starts no restore; the same request with a true CRC32C starts one.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-rstc32c-")
    placement = {}
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _delete_everything(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "cold/report-2019.csv"
    s3.put_object(Bucket=bucket, Key=key, Body=b"year,total\n2019,1200\n", StorageClass="GLACIER")
    head = s3.head_object(Bucket=bucket, Key=key)
    assert head.get("StorageClass") == "GLACIER", (
        f"the archived object reports StorageClass {head.get('StorageClass')!r}"
    )
    assert "Restore" not in head, f"a fresh GLACIER object already reports Restore {head['Restore']!r}"

    event = "before-sign.s3.RestoreObject"
    s3.meta.events.register(event, _corrupt_crc32c)
    try:
        refused = _code_and_message(lambda: s3.restore_object(
            Bucket=bucket, Key=key, ChecksumAlgorithm="CRC32C", RestoreRequest=_RESTORE,
        ))
    finally:
        s3.meta.events.unregister(event, _corrupt_crc32c)
    code, message = refused
    assert code == "BadDigest", f"RestoreObject with a wrong CRC32C answered code {code!r}, expected BadDigest"
    want = "The CRC32C you specified did not match the calculated checksum."
    assert message == want, f"RestoreObject with a wrong CRC32C answered message {message!r}, expected {want!r}"
    after = s3.head_object(Bucket=bucket, Key=key)
    assert "Restore" not in after, (
        f"the refused RestoreObject still started a restore: Restore={after.get('Restore')!r}"
    )

    started = s3.restore_object(
        Bucket=bucket, Key=key, ChecksumAlgorithm="CRC32C", RestoreRequest=_RESTORE,
    )
    status = started["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"RestoreObject with a true CRC32C answered HTTP {status}, expected 202"
    state = s3.head_object(Bucket=bucket, Key=key).get("Restore")
    assert state is not None and state.startswith("ongoing-request="), (
        f"after the accepted RestoreObject, HeadObject reports Restore={state!r}, expected a restore record"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
