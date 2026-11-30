"""delete-objects-with-a-mismatched-crc32-checksum-rejected-and-no-delete-marker-lands."""
from __future__ import annotations

import base64
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-with-a-mismatched-crc32-checksum-rejected-and-no-delete-marker-lands"
GROUP = "delete_objects"
SERVICES = ["s3"]


def _crc32_b64(data: bytes) -> str:
    return base64.b64encode((zlib.crc32(data) & 0xFFFFFFFF).to_bytes(4, "big")).decode("ascii")


def _destroy_bucket(s3, bucket: str) -> None:
    """Delete every version and marker, then the bucket; only NoSuchBucket means it is gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected DeleteObjects to be refused, but it returned {result!r}")


def _markers(s3, bucket: str, prefix: str) -> list[str]:
    """Keys under ``prefix`` that carry a delete marker."""
    found = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=prefix):
        found.extend(m["Key"] for m in page.get("DeleteMarkers", []))
    return sorted(found)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DeleteObjects with ChecksumAlgorithm CRC32 checks the CRC32 of its body: a CRC32 of other bytes
    is refused with BadDigest and lays no delete marker; the matching CRC32 lays one per key.
    """
    s3 = ctx.client("s3")
    tamper = {"on": False}

    def _swap_crc32(request, **_):
        if tamper["on"]:
            body = request.body if isinstance(request.body, bytes) else request.body.encode()
            request.headers.replace_header("x-amz-checksum-crc32", _crc32_b64(body + b"\n"))

    s3.meta.events.register("before-sign.s3.DeleteObjects", _swap_crc32)

    bucket = ctx.unique_name("sim2real-delcrc-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _destroy_bucket(s3, bucket))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    keys = ["archive/jan.log", "archive/feb.log"]
    for key in [*keys, "probe/control.log"]:
        s3.put_object(Bucket=bucket, Key=key, Body=f"{key} lines\n".encode())

    done = s3.delete_objects(
        Bucket=bucket, Delete={"Objects": [{"Key": "probe/control.log"}]}, ChecksumAlgorithm="CRC32"
    )
    assert [d.get("DeleteMarker") for d in done.get("Deleted", [])] == [True], (
        f"the control DeleteObjects with a matching CRC32 returned {done.get('Deleted')!r}, "
        f"errors {done.get('Errors')!r}"
    )
    assert _markers(s3, bucket, "probe/") == ["probe/control.log"], (
        f"the control left markers on {_markers(s3, bucket, 'probe/')!r}"
    )

    batch = {"Objects": [{"Key": k} for k in keys]}
    tamper["on"] = True
    code, message = _rejection(
        lambda: s3.delete_objects(Bucket=bucket, Delete=batch, ChecksumAlgorithm="CRC32")
    )
    assert code == "BadDigest", f"DeleteObjects with a CRC32 of other bytes answered {code!r}"
    assert message == "The CRC32 you specified did not match the calculated checksum.", (
        f"the BadDigest refusal carried the message {message!r}"
    )
    assert _markers(s3, bucket, "archive/") == [], (
        f"the refused DeleteObjects laid delete markers on {_markers(s3, bucket, 'archive/')!r}"
    )
    for key in keys:
        data = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert data == f"{key} lines\n".encode(), f"{key!r} now reads {data!r}"

    tamper["on"] = False
    done = s3.delete_objects(Bucket=bucket, Delete=batch, ChecksumAlgorithm="CRC32")
    deleted = sorted((d["Key"], d.get("DeleteMarker")) for d in done.get("Deleted", []))
    assert deleted == sorted((k, True) for k in keys), (
        f"the identical batch with a matching CRC32 returned {done.get('Deleted')!r}, "
        f"errors {done.get('Errors')!r}"
    )
    assert _markers(s3, bucket, "archive/") == sorted(keys), (
        f"after the accepted batch the markers are on {_markers(s3, bucket, 'archive/')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
