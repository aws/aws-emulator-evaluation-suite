"""slash-only-object-keys-round-trip-in-path-style-without-touching-bucket."""
from __future__ import annotations

import hashlib
import urllib.parse

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "slash-only-object-keys-round-trip-in-path-style-without-touching-bucket"
GROUP = "object-keys"
SERVICES = ["s3"]


def _path_client(ctx):
    """An S3 client that addresses buckets in the request path."""
    return ctx.client("s3", config=Config(s3={"addressing_style": "path"}))


def _record_paths(s3) -> list:
    """(operation, request path) for every request the client sends."""
    seen: list = []

    def hook(request, event_name, **_):
        seen.append((event_name.rsplit(".", 1)[-1], urllib.parse.urlsplit(request.url).path))

    s3.meta.events.register("before-send.s3", hook)
    return seen


def _refusal(fn) -> tuple:
    """(HTTP status, code, message) of the refusal ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket; a bucket already gone is fine."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _listing(s3, bucket: str) -> list:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return [(o["Key"], o["Size"]) for page in pages for o in page.get("Contents", [])]


def _round_trip(s3, paths: list, bucket: str, key: str, body: bytes) -> None:
    """The absent, written, read and deleted states of ``key``, each sent to /<bucket>/<key>."""
    want_path = f"/{bucket}/{key}"
    missing = ("NoSuchKey", "The specified key does not exist.")

    del paths[:]
    got = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert got == (404, "404", "Not Found"), f"HeadObject of absent key {key!r} gave {got!r}"
    got = _refusal(lambda: s3.get_object(Bucket=bucket, Key=key))
    assert got == (404, *missing), f"GetObject of absent key {key!r} gave {got!r}"

    put = s3.put_object(Bucket=bucket, Key=key, Body=body)
    assert put["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"PutObject of key {key!r} answered {put['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    md5 = f'"{hashlib.md5(body).hexdigest()}"'
    assert put["ETag"] == md5, f"PutObject of key {key!r} returned ETag {put['ETag']!r}, not {md5}"
    listed = _listing(s3, bucket)
    assert listed == [(key, len(body))], f"after writing key {key!r} the bucket lists {listed!r}"

    got_obj = s3.get_object(Bucket=bucket, Key=key)
    data = got_obj["Body"].read()
    assert data == body, f"GetObject of key {key!r} returned {data!r}, expected {body!r}"
    assert got_obj["ETag"] == md5, f"GetObject of key {key!r} returned ETag {got_obj['ETag']!r}"

    resp = s3.delete_object(Bucket=bucket, Key=key)
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"DeleteObject of key {key!r} answered HTTP {status!r}, expected 204"
    got = _refusal(lambda: s3.get_object(Bucket=bucket, Key=key))
    assert got == (404, *missing), f"GetObject of deleted key {key!r} gave {got!r}"
    assert _listing(s3, bucket) == [], f"after deleting {key!r} the bucket lists {_listing(s3, bucket)!r}"
    hb = s3.head_bucket(Bucket=bucket)
    assert hb["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"HeadBucket after deleting key {key!r} answered {hb['ResponseMetadata']['HTTPStatusCode']!r}"
    )

    object_ops = {"HeadObject", "GetObject", "PutObject", "DeleteObject"}
    sent = [(op, p) for op, p in paths if op in object_ops]
    wrong = [(op, p) for op, p in sent if p != want_path]
    assert not wrong, (
        f"object requests for key {key!r} went to {sent!r}; each must be sent to {want_path!r}"
    )
    unsent = sorted(object_ops - {op for op, _ in sent})
    assert not unsent, f"no request was recorded for {unsent!r} on key {key!r}"


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The object keys '/' and '//' (paths /<bucket>// and /<bucket>///) are ordinary keys: absent,
    then written, listed, read byte-exact and deleted, and the bucket itself is never deleted.
    """
    s3 = _path_client(ctx)
    bucket = ctx.unique_name("sim2real-slashkey-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    assert _listing(s3, bucket) == [], f"a new bucket lists {_listing(s3, bucket)!r}"

    paths = _record_paths(s3)
    _round_trip(s3, paths, bucket, "/", b"single slash key payload\n")
    _round_trip(s3, paths, bucket, "//", b"double slash key payload, longer\n")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
