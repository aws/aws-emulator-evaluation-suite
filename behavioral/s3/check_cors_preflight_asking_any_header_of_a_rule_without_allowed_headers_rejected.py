"""cors-preflight-asking-any-header-of-a-rule-without-allowed-headers-rejected."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cors-preflight-asking-any-header-of-a-rule-without-allowed-headers-rejected"
GROUP = "cors"
SERVICES = ["s3"]

_SITE = "https://editor.example.com"
_PATH = "assets/logo.svg"
_NOT_ALLOWED = (
    "CORSResponse: This CORS request is not allowed. This is usually because the evalution of "
    "Origin, request method / Access-Control-Request-Method or Access-Control-Request-Headers "
    "are not whitelisted by the resource's CORS spec."
)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A rule that lists no AllowedHeaders grants a header-free DELETE preflight but refuses one that
    asks for any request header with 403 AccessForbidden, until the rule allows that header.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ManageCorsUsing.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    bare = {"AllowedOrigins": [_SITE], "AllowedMethods": ["DELETE"]}
    s3.put_bucket_cors(Bucket=bucket, CORSConfiguration={"CORSRules": [bare]})
    stored = s3.get_bucket_cors(Bucket=bucket)["CORSRules"][0]
    assert "AllowedHeaders" not in stored, f"GetBucketCors invented AllowedHeaders: {stored!r}"
    url = ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{urllib.parse.quote(_PATH)}", bucket, _PATH
    )

    plain = {"Origin": _SITE, "Access-Control-Request-Method": "DELETE"}
    headers = _preflight_until(ctx, url, plain, 200)
    assert headers.get("access-control-allow-origin") == _SITE, (
        f"the header-free preflight's Allow-Origin was {headers.get('access-control-allow-origin')!r}"
    )
    assert "access-control-allow-headers" not in headers, (
        f"the header-free preflight granted headers {headers.get('access-control-allow-headers')!r}"
    )

    # A user-metadata name and a standard header name are refused alike: no header is allowed.
    for name in ("x-amz-meta-reason", "content-type"):
        probe = dict(plain, **{"Access-Control-Request-Headers": name})
        status, headers, body = _send(ctx, "OPTIONS", url, probe)
        assert status == 403, f"asking for {name} answered {status}: {body[:300]!r}"
        doc = ET.fromstring(body)
        got = (doc.findtext("Code"), doc.findtext("Message"), doc.findtext("Method"),
               doc.findtext("ResourceType"))
        assert got == ("AccessForbidden", _NOT_ALLOWED, "DELETE", "OBJECT"), (
            f"the preflight asking for {name}: (Code, Message, Method, ResourceType) was {got!r}"
        )
        leaked = {k: v for k, v in headers.items() if k.startswith("access-control-")}
        assert leaked == {}, f"the preflight asking for {name} still carried {leaked!r}"

    asking = dict(plain, **{"Access-Control-Request-Headers": "x-amz-meta-reason"})

    # Naming the header in the rule turns the identical preflight into a grant.
    listed = dict(bare, AllowedHeaders=["x-amz-meta-reason"])
    s3.put_bucket_cors(Bucket=bucket, CORSConfiguration={"CORSRules": [listed]})
    headers = _preflight_until(ctx, url, asking, 200)
    granted = (headers.get("access-control-allow-headers") or "").strip().lower()
    assert granted == "x-amz-meta-reason", f"after listing the header the grant named {granted!r}"


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _send(ctx, method, url, headers):
    """(status, lower-cased headers, body) of one raw HTTP request; error statuses are returned."""
    request = urllib.request.Request(url, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=60, context=_tls(ctx.http_verify)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def _preflight_until(ctx, url, headers, want):
    """The headers of the first preflight answering ``want``; a CORS change may take a moment."""
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left / 3))
    deadline = time.monotonic() + budget
    while True:
        status, got, body = _send(ctx, "OPTIONS", url, headers)
        if status == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the preflight {headers!r} answered {status}, not {want}, after "
                                 f"{budget:.0f}s: {body[:300]!r}")
        time.sleep(2)


def _drop_bucket(s3, bucket):
    """Delete every object version in the bucket, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as err:
        if err.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3):
    """A new tagged bucket in the check's Region, deleted at cleanup."""
    bucket = ctx.unique_name("sim2real-corsbare-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
