"""s3-website-hosting-get-rejected-for-a-bucket-never-configured."""

from __future__ import annotations

import json
import re
import secrets
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-website-hosting-get-rejected-for-a-bucket-never-configured"
GROUP = "website-config-rejected"
SERVICES = ["s3"]

_INDEX = b"<!doctype html><title>site index</title><p>hello from the configured twin</p>"
_NO_WEBSITE_MESSAGE = "The specified bucket does not have a website configuration"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """An HTTP GET at the website endpoint hostname of a bucket never configured for website
    hosting answers 404 NoSuchWebsiteConfiguration and never the bucket's object bytes; a twin
    bucket with hosting enabled serves 200 at the same path at the same moment.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteEndpoints.html
    """
    s3 = ctx.client("s3")
    plain = _new_bucket(ctx, s3, "sim2real-scn-web-plain-")
    site = _new_bucket(ctx, s3, "sim2real-scn-web-site-")

    s3.put_object(Bucket=plain, Key="index.html", Body=_INDEX, ContentType="text/html")
    # Only requests carrying this per-run secret as Referer may read the bucket's objects.
    referer = secrets.token_urlsafe(32)
    _make_public_read(s3, plain, referer)
    s3.put_object(Bucket=site, Key="index.html", Body=_INDEX, ContentType="text/html")
    _make_public_read(s3, site, referer)
    s3.put_bucket_website(Bucket=site, WebsiteConfiguration={"IndexDocument": {"Suffix": "index.html"}})

    base_site = _website_base_url(ctx, site, referer)
    _, _, body = _await_http(ctx, referer, f"{base_site}/", expect_status=200)
    assert body == _INDEX, (
        f"the twin bucket's website endpoint must serve the index document's exact bytes once "
        f"hosting is enabled; got {body[:200]!r}"
    )

    base_plain = _website_base_url(ctx, plain, referer)
    status, _, body = _http(ctx, referer, "GET", f"{base_plain}/")
    assert status == 404, (
        f"GET {base_plain}/ on a bucket never configured for website hosting returned {status}, "
        f"expected 404"
    )
    fields = _html_error_fields(body)
    assert fields.get("Code") == "NoSuchWebsiteConfiguration", (
        f"the website endpoint's 404 page does not name NoSuchWebsiteConfiguration: {body[:300]!r}"
    )
    assert fields.get("Message") == _NO_WEBSITE_MESSAGE, fields.get("Message")
    assert _INDEX not in body, (
        "the website endpoint served the never-configured bucket's object bytes instead of "
        "refusing the request"
    )


def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a uniquely-named, tagged bucket in the run's region; register its teardown."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket,
        Tagging={"TagSet": [{"Key": "sim2real:managed", "Value": "true"},
                             {"Key": "sim2real:check", "Value": CHECK}]},
    )
    return bucket


def _delete_bucket(s3, bucket: str) -> None:
    """Empty every object version and delete marker, then delete the bucket. TEARDOWN ONLY."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for o in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=o["Key"], VersionId=o["VersionId"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchKey"):
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_public_read(s3, bucket: str, referer: str) -> None:
    """Anonymous s3:GetObject on this bucket's objects for requests whose Referer is `referer`.

    A Referer-conditioned grant still counts as public, so only BlockPublicPolicy and
    RestrictPublicBuckets are lifted; the ACL blocks stay on.
    """
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                        "BlockPublicPolicy": False, "RestrictPublicBuckets": False},
    )
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Sid": "PublicRead", "Effect": "Allow", "Principal": "*",
                       "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*",
                       "Condition": {"StringEquals": {"aws:Referer": referer}}}],
    }))


def _website_base_url(ctx, bucket: str, referer: str) -> str:
    """The bucket's website base URL, chosen from the documented candidate hostnames.

    TRANSPORT DERIVATION ONLY — no assertion forks on which candidate answered. AWS documents two
    hostname shapes ("s3-website dot Region" and "s3-website dash Region"); an HTTP error response
    still counts as reachable, only a connection failure rules a candidate out.
    """
    # The documented website hosts, dot form first (HTTP-only: no SSL on AWS's website endpoints).
    candidates = ctx.s3_website_urls(
        [f"http://{bucket}.s3-website.{ctx.region}.amazonaws.com",
         f"http://{bucket}.s3-website-{ctx.region}.amazonaws.com"],
        bucket,
    )
    reachable = []
    for candidate in candidates:
        try:
            _http(ctx, referer, "GET", f"{candidate}/")
        except urllib.error.URLError:
            continue  # discovery only; if none is reachable the assert below fails the check
        reachable.append(candidate)
    assert reachable, f"no S3 website endpoint candidate for {bucket} answered: {candidates}"
    return reachable[0]


def _http(ctx, referer, method: str, url: str, headers=None, data=None):
    """Raw HTTP carrying `referer`; returns (status, lowercased headers, body).

    3xx/4xx/5xx are answers, not errors."""
    target_url, route_headers = ctx.endpoint_route(url)
    req = urllib.request.Request(target_url, method=method, data=data, headers=route_headers)
    req.add_header("Referer", referer)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


def _await_http(ctx, referer, url: str, *, expect_status: int):
    """GET url until it answers expect_status, with a deadline. Website configuration can take a
    few seconds to become effective; this RAISES rather than returning its last answer."""
    deadline = time.monotonic() + 90.0
    last = None
    while time.monotonic() < deadline:
        last = _http(ctx, referer, "GET", url)
        if last[0] == expect_status:
            return last
        time.sleep(3.0)
    raise AssertionError(
        f"GET {url} never returned {expect_status} within 90s; last answer was HTTP {last[0]} with "
        f"body {last[2][:200]!r}"
    )


def _html_error_fields(body: bytes) -> dict:
    """The `<li>Name: value</li>` fields of an S3 website HTML error page."""
    fields = {}
    for item in re.findall(r"<li>(.*?)</li>", body.decode("utf-8", "replace"), flags=re.S):
        name, sep, value = item.partition(": ")
        if sep:
            fields[name] = value
    return fields


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
