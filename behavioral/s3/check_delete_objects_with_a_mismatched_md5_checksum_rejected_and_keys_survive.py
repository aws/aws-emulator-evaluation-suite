"""delete-objects-with-a-mismatched-md5-checksum-rejected-and-keys-survive."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-with-a-mismatched-md5-checksum-rejected-and-keys-survive"
GROUP = "delete_objects"
SERVICES = ["s3"]


def _md5_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.md5(data).digest()).decode("ascii")


def _remove_bucket(s3, bucket: str) -> None:
    """Delete every version and marker, then the bucket; only NoSuchBucket means it is gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected DeleteObjects to be refused, but it returned {result!r}")


def _head_code(s3, bucket: str, key: str) -> str:
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "200"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DeleteObjects validates an x-amz-checksum-md5 request checksum: the MD5 of the body deletes
    the keys, and an MD5 of other bytes is refused with BadDigest and deletes none of them.
    """
    s3 = ctx.client("s3")
    # The SDK computes no MD5, so the request carries a precalculated one in place of its CRC32.
    md5_of = {"mode": "body"}

    def _use_md5(request, **_):
        body = request.body if isinstance(request.body, bytes) else request.body.encode()
        for name in [h for h in request.headers if h.lower().startswith("x-amz-checksum-")]:
            del request.headers[name]
        del request.headers["x-amz-sdk-checksum-algorithm"]
        signed = body if md5_of["mode"] == "body" else body + b"<!-- altered -->"
        request.headers["x-amz-sdk-checksum-algorithm"] = "MD5"
        request.headers["x-amz-checksum-md5"] = _md5_b64(signed)

    s3.meta.events.register("before-sign.s3.DeleteObjects", _use_md5)

    bucket = ctx.unique_name("sim2real-delmd5-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))

    control, kept = "batch/control.txt", ["batch/a.txt", "batch/b.txt"]
    for key in [control, *kept]:
        s3.put_object(Bucket=bucket, Key=key, Body=f"contents of {key}".encode())

    done = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": control}]})
    assert [d["Key"] for d in done.get("Deleted", [])] == [control], (
        f"the control DeleteObjects with a matching MD5 deleted {done.get('Deleted')!r}, "
        f"errors {done.get('Errors')!r}"
    )
    assert _head_code(s3, bucket, control) == "404", "the control key is still readable"

    batch = {"Objects": [{"Key": k} for k in kept]}
    md5_of["mode"] = "other"
    code, message = _refusal(lambda: s3.delete_objects(Bucket=bucket, Delete=batch))
    assert code == "BadDigest", f"DeleteObjects with an MD5 of other bytes answered {code!r}"
    assert message == "The MD5 you specified did not match the calculated checksum.", (
        f"the BadDigest refusal carried the message {message!r}"
    )
    for key in kept:
        assert _head_code(s3, bucket, key) == "200", (
            f"the refused DeleteObjects still removed {key!r}"
        )

    md5_of["mode"] = "body"
    done = s3.delete_objects(Bucket=bucket, Delete=batch)
    assert sorted(d["Key"] for d in done.get("Deleted", [])) == kept, (
        f"the identical batch with a matching MD5 deleted {done.get('Deleted')!r}, "
        f"errors {done.get('Errors')!r}"
    )
    for key in kept:
        assert _head_code(s3, bucket, key) == "404", f"{key!r} is still readable after deletion"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
