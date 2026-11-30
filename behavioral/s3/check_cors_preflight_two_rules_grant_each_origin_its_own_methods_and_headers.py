"""cors-preflight-two-rules-grant-each-origin-its-own-methods-and-headers."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cors-preflight-two-rules-grant-each-origin-its-own-methods-and-headers"
GROUP = "cors"
SERVICES = ["s3"]

_STOREFRONT = "https://storefront.example.com"
_BACKOFFICE = "https://backoffice.example.org"
_OBJECT_KEY = "catalog/items.csv"
_RULES = [
    {
        "ID": "storefront-writes",
        "AllowedOrigins": [_STOREFRONT],
        "AllowedMethods": ["GET", "PUT"],
        "AllowedHeaders": ["x-amz-meta-sku"],
        "ExposeHeaders": ["ETag"],
        "MaxAgeSeconds": 300,
    },
    {
        "ID": "backoffice-deletes",
        "AllowedOrigins": [_BACKOFFICE],
        "AllowedMethods": ["DELETE"],
        "AllowedHeaders": ["x-amz-meta-reason"],
        "MaxAgeSeconds": 900,
    },
]


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A CORS configuration with one rule per origin answers each origin's preflight with that
    origin's own rule: its methods, its requested header, its exposed headers and its max age.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/cors.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key=_OBJECT_KEY, Body=b"sku,qty\nA1,3\n", ContentType="text/csv")
    s3.put_bucket_cors(Bucket=bucket, CORSConfiguration={"CORSRules": _RULES})

    stored = s3.get_bucket_cors(Bucket=bucket)["CORSRules"]
    stored_ids = [rule.get("ID") for rule in stored]
    assert stored_ids == ["storefront-writes", "backoffice-deletes"], (
        f"GetBucketCors returned rule ids {stored_ids!r}, expected both rules in order"
    )

    url = ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{urllib.parse.quote(_OBJECT_KEY)}",
        bucket, _OBJECT_KEY,
    )

    status, got, body = _preflight_once_allowed(ctx, url, _STOREFRONT, "PUT", "x-amz-meta-sku")
    assert status == 200, f"storefront PUT preflight answered {status}: {body[:300]!r}"
    want = {
        "access-control-allow-origin": _STOREFRONT,
        "access-control-allow-methods": "GET, PUT",
        "access-control-allow-headers": "x-amz-meta-sku",
        "access-control-expose-headers": "ETag",
        "access-control-max-age": "300",
        "access-control-allow-credentials": "true",
    }
    assert _cors_headers(got) == want, (
        f"storefront preflight carried {_cors_headers(got)!r}, expected its own rule {want!r}"
    )

    status, got, body = _preflight_once_allowed(ctx, url, _BACKOFFICE, "DELETE", "x-amz-meta-reason")
    assert status == 200, f"backoffice DELETE preflight answered {status}: {body[:300]!r}"
    want = {
        "access-control-allow-origin": _BACKOFFICE,
        "access-control-allow-methods": "DELETE",
        "access-control-allow-headers": "x-amz-meta-reason",
        "access-control-max-age": "900",
        "access-control-allow-credentials": "true",
    }
    assert _cors_headers(got) == want, (
        f"backoffice preflight carried {_cors_headers(got)!r}, expected its own rule {want!r}"
    )


def _cors_headers(headers: dict) -> dict:
    return {k: v for k, v in headers.items() if k.startswith("access-control-")}


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _options(ctx, url: str, origin: str, method: str, header: str):
    """(status, lower-cased response headers, body) of one unsigned preflight."""
    req = urllib.request.Request(url, method="OPTIONS", headers={
        "Origin": origin,
        "Access-Control-Request-Method": method,
        "Access-Control-Request-Headers": header,
    })
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def _preflight_once_allowed(ctx, url: str, origin: str, method: str, header: str):
    """Repeat a preflight until it answers 200, since a new CORS configuration takes a moment
    to reach every front end; raise with the last answer when the wait runs out."""
    stop = time.monotonic() + 45.0
    left = ctx.time_left()
    if left is not None:
        stop = min(stop, time.monotonic() + max(5.0, left / 4))
    while True:
        status, headers, body = _options(ctx, url, origin, method, header)
        if status == 200 or time.monotonic() >= stop:
            return status, headers, body
        time.sleep(2)


def _empty_and_drop(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-corsorig-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_drop(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
