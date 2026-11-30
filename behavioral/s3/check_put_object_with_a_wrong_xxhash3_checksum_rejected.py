"""put-object-with-a-wrong-xxhash3-checksum-rejected."""

from __future__ import annotations

import base64

from awscrt.checksums import XXHash
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-with-a-wrong-xxhash3-checksum-rejected"
GROUP = "data_integrity"
SERVICES = ["s3"]

_BODY = b"sensor=7;readings=" + b",".join(str(n * n).encode() for n in range(300))
_OTHER = _BODY[:-1] + b"9"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _xxh3(data: bytes) -> str:
    return base64.b64encode(XXHash.compute_xxhash3_64(data)).decode()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutObject carrying an XXHASH3 value that is not the digest of its body is refused BadDigest
    and stores nothing; the same body with its true XXHASH3 is stored and reported with it.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xxh3-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    right = _xxh3(_BODY)
    wrong = _xxh3(_OTHER)
    assert right != wrong, "the two bodies must have distinct XXHASH3 digests"

    control_key = "control/readings.txt"
    control = s3.put_object(Bucket=bucket, Key=control_key, Body=_BODY, ChecksumXXHASH3=right)
    assert control.get("ChecksumXXHASH3") == right, (
        f"the control PutObject echoed {control.get('ChecksumXXHASH3')!r}, expected {right!r}"
    )

    key = "refused/readings.txt"
    got = _refusal(lambda: s3.put_object(Bucket=bucket, Key=key, Body=_BODY, ChecksumXXHASH3=wrong))
    message = "The XXHASH3 you specified did not match the calculated checksum."
    want = ("BadDigest", message)
    assert got == want, f"a mismatched XXHASH3 was answered {got!r}, expected {want!r}"
    absent = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert absent == ("404", "Not Found"), f"HeadObject after the refused put answered {absent!r}"

    stored = s3.put_object(Bucket=bucket, Key=key, Body=_BODY, ChecksumXXHASH3=right)
    assert stored.get("ChecksumXXHASH3") == right, (
        f"the corrected PutObject echoed {stored.get('ChecksumXXHASH3')!r}, expected {right!r}"
    )
    read = s3.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    data = read["Body"].read()
    assert data == _BODY, f"GetObject returned {len(data)} bytes that differ from the body sent"
    assert read.get("ChecksumXXHASH3") == right, (
        f"GetObject returned ChecksumXXHASH3 {read.get('ChecksumXXHASH3')!r}, expected {right!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
