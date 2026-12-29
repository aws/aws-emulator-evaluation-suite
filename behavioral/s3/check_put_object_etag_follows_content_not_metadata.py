"""put-object-etag-follows-content-not-metadata."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-etag-follows-content-not-metadata"
GROUP = "object-integrity"
SERVICES = ["s3"]

_FIRST = b"ledger export, revision one\n"
_SECOND = b"ledger export, revision two, with one more line\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _quoted_md5(data: bytes) -> str:
    return f'"{hashlib.md5(data).hexdigest()}"'


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-behav-etagmd-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An object's ETag reflects its bytes, not its metadata: rewriting the same bytes with new
    metadata keeps the ETag while the new metadata is served, and new bytes give a new ETag.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_Object.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    key = "exports/ledger.txt"

    first = s3.put_object(Bucket=bucket, Key=key, Body=_FIRST, ContentType="text/plain",
                          Metadata={"revision": "a"})
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))
    assert first["ETag"] == _quoted_md5(_FIRST), (
        f"the first write returned ETag {first['ETag']!r}, expected the MD5 {_quoted_md5(_FIRST)!r}"
    )

    second = s3.put_object(Bucket=bucket, Key=key, Body=_FIRST,
                           ContentType="application/octet-stream", CacheControl="no-store",
                           Metadata={"revision": "b", "owner": "finance"})
    assert second["ETag"] == first["ETag"], (
        f"rewriting the same bytes with new metadata changed the ETag from {first['ETag']!r} "
        f"to {second['ETag']!r}"
    )
    head = s3.head_object(Bucket=bucket, Key=key)
    served = (head["ETag"], head["ContentType"], head.get("CacheControl"), head["Metadata"])
    assert served == (first["ETag"], "application/octet-stream", "no-store",
                      {"revision": "b", "owner": "finance"}), (
        f"after the metadata-only rewrite HeadObject served {served!r}"
    )

    third = s3.put_object(Bucket=bucket, Key=key, Body=_SECOND,
                          ContentType="application/octet-stream", CacheControl="no-store",
                          Metadata={"revision": "b", "owner": "finance"})
    assert third["ETag"] == _quoted_md5(_SECOND) and third["ETag"] != first["ETag"], (
        f"new bytes under the same metadata returned ETag {third['ETag']!r}, expected "
        f"{_quoted_md5(_SECOND)!r}"
    )
    got = s3.get_object(Bucket=bucket, Key=key)
    body = got["Body"].read()
    assert (body, got["ETag"], got["Metadata"]) == (
        _SECOND, third["ETag"], {"revision": "b", "owner": "finance"}
    ), f"GetObject served {(body, got['ETag'], got['Metadata'])!r} after the content rewrite"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
