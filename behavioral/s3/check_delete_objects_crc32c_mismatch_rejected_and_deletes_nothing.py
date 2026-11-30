"""delete-objects-crc32c-mismatch-rejected-and-deletes-nothing."""
from __future__ import annotations

import base64

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-crc32c-mismatch-rejected-and-deletes-nothing"
GROUP = "request-checksums"
SERVICES = ["s3"]

_HEADER = "x-amz-checksum-crc32c"


def _flip_crc32c(request, **_):
    """Replace the request's CRC32C with its bitwise complement, which never matches the body."""
    sent = request.headers.get(_HEADER)
    if sent is None:
        raise AssertionError(f"the request carried no {_HEADER} header to corrupt")
    value = int.from_bytes(base64.b64decode(sent), "big") ^ 0xFFFFFFFF
    del request.headers[_HEADER]
    request.headers[_HEADER] = base64.b64encode(value.to_bytes(4, "big")).decode()


def _rejection(fn) -> tuple[str, str]:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _keys(s3, bucket: str) -> list:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DeleteObjects sent with ChecksumAlgorithm CRC32C deletes the listed keys; the same request
    whose CRC32C does not match its body is refused with BadDigest and deletes none of them.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-delc32c-")
    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    for key in ("spool/a.txt", "spool/b.txt", "spool/c.txt", "keep/d.txt"):
        s3.put_object(Bucket=bucket, Key=key, Body=f"contents of {key}".encode())

    control = s3.delete_objects(
        Bucket=bucket, ChecksumAlgorithm="CRC32C",
        Delete={"Objects": [{"Key": "spool/a.txt"}], "Quiet": False},
    )
    removed = [d["Key"] for d in control.get("Deleted", [])]
    assert removed == ["spool/a.txt"] and not control.get("Errors"), (
        f"control DeleteObjects returned Deleted={removed!r} Errors={control.get('Errors')!r}"
    )
    assert _keys(s3, bucket) == ["keep/d.txt", "spool/b.txt", "spool/c.txt"], (
        f"after the control delete the bucket holds {_keys(s3, bucket)!r}"
    )

    batch = {"Objects": [{"Key": "spool/b.txt"}, {"Key": "spool/c.txt"}], "Quiet": False}
    event = "before-sign.s3.DeleteObjects"
    s3.meta.events.register(event, _flip_crc32c)
    try:
        refused = _rejection(
            lambda: s3.delete_objects(Bucket=bucket, ChecksumAlgorithm="CRC32C", Delete=batch)
        )
    finally:
        s3.meta.events.unregister(event, _flip_crc32c)
    code, message = refused
    assert code == "BadDigest", f"DeleteObjects with a wrong CRC32C answered code {code!r}, expected BadDigest"
    want = "The CRC32C you specified did not match the calculated checksum."
    assert message == want, f"DeleteObjects with a wrong CRC32C answered message {message!r}, expected {want!r}"
    assert _keys(s3, bucket) == ["keep/d.txt", "spool/b.txt", "spool/c.txt"], (
        f"the refused DeleteObjects removed keys: the bucket now holds {_keys(s3, bucket)!r}"
    )

    retried = s3.delete_objects(Bucket=bucket, ChecksumAlgorithm="CRC32C", Delete=batch)
    gone = sorted(d["Key"] for d in retried.get("Deleted", []))
    assert gone == ["spool/b.txt", "spool/c.txt"] and not retried.get("Errors"), (
        f"the intact DeleteObjects returned Deleted={gone!r} Errors={retried.get('Errors')!r}"
    )
    assert _keys(s3, bucket) == ["keep/d.txt"], (
        f"after the intact delete the bucket holds {_keys(s3, bucket)!r}, expected only keep/d.txt"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
