"""cors-headers-on-header-signed-requests-follow-the-bucket-rule."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cors-headers-on-header-signed-requests-follow-the-bucket-rule"
GROUP = "cors"
SERVICES = ["s3"]

_ORIGIN = "https://app.sim2real-probe.example.com"
_OTHER_ORIGIN = "https://elsewhere.sim2real-probe.example.com"
_RULE = {
    "AllowedOrigins": [_ORIGIN],
    "AllowedMethods": ["GET", "PUT", "HEAD", "POST"],
    "AllowedHeaders": ["*"],
    "ExposeHeaders": ["ETag"],
    "MaxAgeSeconds": 600,
}
_GRANTED = {
    "access-control-allow-origin": _ORIGIN,
    "access-control-allow-methods": "GET, PUT, HEAD, POST",
    "access-control-expose-headers": "ETag",
    "access-control-max-age": "600",
    "access-control-allow-credentials": "true",
}


def _budget_s(ctx, want: float) -> float:
    """``want`` seconds, capped by what the run budget has left."""
    left = ctx.time_left()
    return want if left is None else max(0.0, min(want, left - 30))


def _budget_spent(ctx) -> bool:
    left = ctx.time_left()
    return left is not None and left <= 30


def _delete_bucket(s3, bucket):
    """Abort open uploads, delete every object, then the bucket; anything but not-found raises."""
    try:
        for up in s3.list_multipart_uploads(Bucket=bucket).get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _cors_headers(op, call):
    """The Access-Control-* response headers and Vary of ``call``; a refused call fails the check."""
    try:
        headers = call()["ResponseMetadata"]["HTTPHeaders"]
    except ClientError as exc:
        err = exc.response["Error"]
        raise AssertionError(
            f"{op} with an Origin header was refused: {err.get('Code')!r} {err.get('Message')!r}"
        ) from exc
    got = {k: v for k, v in headers.items() if k.startswith("access-control-")}
    if "vary" in headers:
        # Vary names a set of request headers; its order is not part of the grant.
        got["vary"] = {token.strip() for token in headers["vary"].split(",")}
    return got


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Header-signed object, listing and multipart calls carrying Origin get no CORS headers before
    the bucket has a rule, the rule's exact grant once one matches, and none for another origin."""
    s3 = ctx.client("s3")
    # A client of its own, so the Origin it adds to every request never reaches another check.
    browser = ctx.client("s3", config=Config(user_agent_extra="sim2real-cors-origin"))
    origin = {"value": _ORIGIN}

    def add_origin(request, **_):
        request.headers["Origin"] = origin["value"]

    browser.meta.events.register("before-sign.s3", add_origin)
    bucket = ctx.unique_name("sim2real-behav-cors-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="app/index.txt", Body=b"index")

    calls = {
        "GetObject": lambda: browser.get_object(Bucket=bucket, Key="app/index.txt"),
        "HeadObject": lambda: browser.head_object(Bucket=bucket, Key="app/index.txt"),
        "PutObject": lambda: browser.put_object(Bucket=bucket, Key="app/upload.txt", Body=b"upload"),
        "ListObjectsV2": lambda: browser.list_objects_v2(Bucket=bucket, Prefix="app/"),
        "GetObjectTagging": lambda: browser.get_object_tagging(Bucket=bucket, Key="app/index.txt"),
        "CreateMultipartUpload": lambda: browser.create_multipart_upload(Bucket=bucket, Key="app/mpu.txt"),
    }
    before = {op: _cors_headers(op, call) for op, call in calls.items()}
    assert before == {op: {} for op in calls}, f"CORS headers before any rule: {before!r}"

    s3.put_bucket_cors(Bucket=bucket, CORSConfiguration={"CORSRules": [_RULE]})
    # A CORS rule takes effect after PutBucketCors returns, so poll every call until all of them
    # carry the grant. The number of calls the poll makes is never graded; only the answers are.
    granted = {**_GRANTED, "vary": {"Origin", "Access-Control-Request-Headers", "Access-Control-Request-Method"}}
    want = {op: granted for op in calls}
    wait_s = _budget_s(ctx, 120)
    deadline, delay = time.monotonic() + wait_s, 1.0
    while (after := {op: _cors_headers(op, call) for op, call in calls.items()}) != want:
        if time.monotonic() > deadline:
            if _budget_spent(ctx):
                raise TimeoutError("the run budget ended before the CORS rule took effect")
            raise AssertionError(f"CORS headers under a matching rule after {wait_s:.0f} s: {after!r}")
        time.sleep(delay)
        delay = min(delay * 2, 8.0)

    origin["value"] = _OTHER_ORIGIN
    other = {op: _cors_headers(op, call) for op, call in calls.items()}
    assert other == {op: {} for op in calls}, f"CORS headers for an origin no rule allows: {other!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
