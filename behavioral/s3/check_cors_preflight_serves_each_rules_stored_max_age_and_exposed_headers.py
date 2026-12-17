"""cors-preflight-serves-each-rules-stored-max-age-and-exposed-headers."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cors-preflight-serves-each-rules-stored-max-age-and-exposed-headers"
GROUP = "cors"
SERVICES = ["s3"]

_KEY = "assets/report.json"
_EDITOR = "https://editor.example.com"
_VIEWER = "https://viewer.example.org"
_RULES = [
    {
        "ID": "editor-writes",
        "AllowedOrigins": [_EDITOR],
        "AllowedMethods": ["PUT", "GET"],
        "AllowedHeaders": ["x-amz-meta-*", "content-type"],
        "ExposeHeaders": ["ETag", "x-amz-version-id"],
        "MaxAgeSeconds": 1200,
    },
    {
        "ID": "viewer-reads",
        "AllowedOrigins": [_VIEWER],
        "AllowedMethods": ["GET"],
    },
]


def _drop_bucket(s3, bucket):
    """Remove the object and the bucket; NoSuchBucket means it is gone."""
    try:
        s3.delete_object(Bucket=bucket, Key=_KEY)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _preflight(ctx, url, origin, method, request_headers=None):
    """(status, lower-cased response headers) of an unsigned OPTIONS preflight to ``url``."""
    sent = {"Origin": origin, "Access-Control-Request-Method": method}
    if request_headers:
        sent["Access-Control-Request-Headers"] = request_headers
    req = urllib.request.Request(url, method="OPTIONS", headers=sent)
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}


def _granted(ctx, url, origin, method, request_headers=None, budget_s=60.0):
    """The first 200 answer to the preflight; a new CORS configuration can take a moment to apply."""
    deadline = time.monotonic() + budget_s
    while True:
        status, headers = _preflight(ctx, url, origin, method, request_headers)
        if status == 200:
            return headers
        if time.monotonic() > deadline:
            raise AssertionError(f"the preflight from {origin} for {method} stayed {status}: {headers!r}")
        time.sleep(2)


def _cors_view(headers):
    return {k: v for k, v in headers.items() if k.startswith("access-control-") or k == "vary"}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """GetBucketCors returns each rule with exactly its own fields, and a preflight matched by a
    rule carries that rule's MaxAgeSeconds and ExposeHeaders, and none from the other rule.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ManageCorsUsing.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cma-")
    config = {"Tags": [{"Key": "sim2real", "Value": CHECK}]}
    if ctx.region != "us-east-1":
        config["LocationConstraint"] = ctx.region
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration=config)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_object(Bucket=bucket, Key=_KEY, Body=b'{"rows": 3}', ContentType="application/json")
    s3.put_bucket_cors(Bucket=bucket, CORSConfiguration={"CORSRules": _RULES})

    stored = s3.get_bucket_cors(Bucket=bucket)["CORSRules"]
    assert stored == _RULES, f"GetBucketCors returned {stored!r}, expected the rules as written {_RULES!r}"

    url = ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{urllib.parse.quote(_KEY)}", bucket, _KEY
    )

    editor = _cors_view(_granted(ctx, url, _EDITOR, "PUT", "x-amz-meta-owner,content-type"))
    want = {
        "access-control-allow-origin": _EDITOR,
        "access-control-allow-methods": "PUT, GET",
        "access-control-allow-headers": "x-amz-meta-owner, content-type",
        "access-control-expose-headers": "ETag, x-amz-version-id",
        "access-control-max-age": "1200",
        "access-control-allow-credentials": "true",
        "vary": "Origin, Access-Control-Request-Headers, Access-Control-Request-Method",
    }
    assert editor == want, f"the editor-rule preflight answered {editor!r}, expected {want!r}"

    viewer = _cors_view(_granted(ctx, url, _VIEWER, "GET"))
    want = {
        "access-control-allow-origin": _VIEWER,
        "access-control-allow-methods": "GET",
        "access-control-allow-credentials": "true",
        "vary": "Origin, Access-Control-Request-Headers, Access-Control-Request-Method",
    }
    assert viewer == want, f"the viewer-rule preflight answered {viewer!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
