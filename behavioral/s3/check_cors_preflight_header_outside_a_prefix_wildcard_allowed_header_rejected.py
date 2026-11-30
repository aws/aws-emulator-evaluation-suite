"""cors-preflight-header-outside-a-prefix-wildcard-allowed-header-rejected."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cors-preflight-header-outside-a-prefix-wildcard-allowed-header-rejected"
GROUP = "cors"
SERVICES = ["s3"]

_SITE = "https://portal.example.net"
_PATH = "drafts/notes.md"
_NOT_ALLOWED = (
    "CORSResponse: This CORS request is not allowed. This is usually because the evalution of "
    "Origin, request method / Access-Control-Request-Method or Access-Control-Request-Headers "
    "are not whitelisted by the resource's CORS spec."
)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """An AllowedHeader "x-amz-meta-*" grants any header under that prefix, but a preflight that also
    asks for a header outside it is refused 403 AccessForbidden until a rule allows that header.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ManageCorsUsing.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    meta_only = {"AllowedOrigins": [_SITE], "AllowedMethods": ["PUT"],
                 "AllowedHeaders": ["x-amz-meta-*"]}
    s3.put_bucket_cors(Bucket=bucket, CORSConfiguration={"CORSRules": [meta_only]})
    url = ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{urllib.parse.quote(_PATH)}", bucket, _PATH
    )

    inside = {"Origin": _SITE, "Access-Control-Request-Method": "PUT",
              "Access-Control-Request-Headers": "x-amz-meta-author,x-amz-meta-stage"}
    headers = _preflight_until(ctx, url, inside, 200)
    granted = _names(headers.get("access-control-allow-headers"))
    assert granted == {"x-amz-meta-author", "x-amz-meta-stage"}, (
        f"headers under the prefix were granted as {granted!r}"
    )

    mixed = {"Origin": _SITE, "Access-Control-Request-Method": "PUT",
             "Access-Control-Request-Headers": "x-amz-meta-author,x-trace-id"}
    status, headers, body = _send(ctx, "OPTIONS", url, mixed)
    assert status == 403, f"a preflight asking for x-trace-id answered {status}: {body[:300]!r}"
    doc = ET.fromstring(body)
    got = (doc.findtext("Code"), doc.findtext("Message"), doc.findtext("Method"),
           doc.findtext("ResourceType"))
    assert got == ("AccessForbidden", _NOT_ALLOWED, "PUT", "OBJECT"), (
        f"the refused preflight's (Code, Message, Method, ResourceType) was {got!r}"
    )
    leaked = {k: v for k, v in headers.items() if k.startswith("access-control-")}
    assert leaked == {}, f"the refused preflight still carried {leaked!r}"

    # Allowing the second prefix as well turns the identical preflight into a grant.
    trace_too = dict(meta_only, AllowedHeaders=["x-amz-meta-*", "x-trace-*"])
    s3.put_bucket_cors(Bucket=bucket, CORSConfiguration={"CORSRules": [trace_too]})
    stored = s3.get_bucket_cors(Bucket=bucket)["CORSRules"][0]["AllowedHeaders"]
    assert stored == ["x-amz-meta-*", "x-trace-*"], f"GetBucketCors returned {stored!r}"
    headers = _preflight_until(ctx, url, mixed, 200)
    granted = _names(headers.get("access-control-allow-headers"))
    assert granted == {"x-amz-meta-author", "x-trace-id"}, (
        f"after allowing x-trace-* the preflight granted {granted!r}"
    )


def _names(value):
    """The set of lower-cased names in a comma-separated header value."""
    return {part.strip().lower() for part in (value or "").split(",") if part.strip()}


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
    bucket = ctx.unique_name("sim2real-corspfx-")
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
