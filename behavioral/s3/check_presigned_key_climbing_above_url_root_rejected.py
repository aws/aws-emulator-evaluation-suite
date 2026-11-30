"""presigned-key-climbing-above-url-root-rejected."""
from __future__ import annotations

import ssl
import urllib.error
import urllib.request

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "presigned-key-climbing-above-url-root-rejected"
GROUP = "object-keys"
SERVICES = ["s3"]

_INSIDE = "media/2024/../../clip.txt"
_CLIMBING = "media/../../../clip.txt"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _send(ctx, method: str, url: str, data: bytes | None = None):
    """(status, body) of one raw request to a presigned URL; an HTTP error status is returned."""
    req = urllib.request.Request(url, method=method, data=data)
    try:
        with urllib.request.urlopen(req, timeout=60, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _keys(s3, bucket: str) -> list:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """S3 refuses with a bare 400 a presigned request whose ../ segments climb above the URL root,
    and stores literally a key whose ../ segments stay within it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-keys.html
    """
    # Path-style URLs carry the bucket as the first path segment, so headroom is the same everywhere.
    s3 = ctx.client("s3", config=Config(signature_version="s3v4", s3={"addressing_style": "path"}))
    bucket = ctx.unique_name("sim2real-behav-dots-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    conf = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **conf)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.head_bucket(Bucket=bucket)

    def url(op: str, key: str) -> str:
        return s3.generate_presigned_url(op, Params={"Bucket": bucket, "Key": key}, ExpiresIn=300)

    status, body = _send(ctx, "PUT", url("put_object", _INSIDE), b"inside")
    assert status == 200, f"presigned PUT of {_INSIDE!r} answered {status}: {body[:300]!r}"
    status, body = _send(ctx, "GET", url("get_object", _INSIDE))
    assert (status, body) == (200, b"inside"), f"presigned GET of {_INSIDE!r}: {status} {body[:300]!r}"

    status, body = _send(ctx, "PUT", url("put_object", _CLIMBING), b"climbing")
    assert (status, body) == (400, b""), (
        f"presigned PUT of {_CLIMBING!r} answered {status} {body[:300]!r}; expected a bare 400")
    status, body = _send(ctx, "GET", url("get_object", _CLIMBING))
    assert (status, body) == (400, b""), (
        f"presigned GET of {_CLIMBING!r} answered {status} {body[:300]!r}; expected a bare 400")

    listed = _keys(s3, bucket)
    assert listed == [_INSIDE], f"after the refused PUT the bucket lists {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
