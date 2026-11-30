"""put-object-sha512-mismatch-rejected-and-no-object-lands."""
from __future__ import annotations

import base64
import hashlib
import os

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-sha512-mismatch-rejected-and-no-object-lands"
GROUP = "checksums"
SERVICES = ["s3"]


def _sha512_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha512(data).digest()).decode()


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _remove_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket`` and then the bucket; a gone bucket is done."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutObject carrying a SHA-512 that does not match its body is refused with BadDigest and
    stores nothing, while the same body with its true SHA-512 is stored under that checksum.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-sha512bad-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))

    body = b"invoice batch " + os.urandom(32).hex().encode()
    true_sum = _sha512_b64(body)
    wrong_sum = _sha512_b64(body + b"\n")

    code, message = _refusal(lambda: s3.put_object(
        Bucket=bucket, Key="refused.txt", Body=body, ChecksumSHA512=wrong_sum
    ))
    assert code == "BadDigest", f"a mismatched SHA-512 was refused with code {code!r}"
    assert message == "The SHA512 you specified did not match the calculated checksum.", (
        f"a mismatched SHA-512 was refused with message {message!r}"
    )
    missing = _refusal(lambda: s3.head_object(Bucket=bucket, Key="refused.txt"))
    assert missing[0] == "404", f"after the refusal HeadObject on the key answered {missing!r}"
    listed = s3.list_objects_v2(Bucket=bucket).get("KeyCount")
    assert listed == 0, f"after the refusal the bucket lists {listed!r} keys, expected 0"

    put = s3.put_object(Bucket=bucket, Key="accepted.txt", Body=body, ChecksumSHA512=true_sum)
    assert put.get("ChecksumSHA512") == true_sum, (
        f"the matching upload echoed ChecksumSHA512={put.get('ChecksumSHA512')!r}, sent {true_sum!r}"
    )
    head = s3.head_object(Bucket=bucket, Key="accepted.txt", ChecksumMode="ENABLED")
    assert head.get("ChecksumSHA512") == true_sum, (
        f"the stored object reports ChecksumSHA512={head.get('ChecksumSHA512')!r}, expected {true_sum!r}"
    )
    assert head["ContentLength"] == len(body), (
        f"the stored object is {head['ContentLength']!r} bytes, wrote {len(body)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
