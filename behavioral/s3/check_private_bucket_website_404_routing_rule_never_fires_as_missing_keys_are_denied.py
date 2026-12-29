"""private-bucket-website-404-routing-rule-never-fires-as-missing-keys-are-denied."""

from __future__ import annotations

import http.client
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "private-bucket-website-404-routing-rule-never-fires-as-missing-keys-are-denied"
GROUP = "website-endpoint"
SERVICES = ["s3"]

_DENIED = ("AccessDenied", "Access Denied")


class _KeepRedirects(urllib.request.HTTPRedirectHandler):
    """Hand a 3xx back to the caller instead of following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _fetch(ctx, url: str):
    """(status, lower-cased headers, body) of an anonymous GET; None status when nothing answered."""
    opener = urllib.request.build_opener(
        _KeepRedirects(), urllib.request.HTTPSHandler(context=_ssl_context(ctx.http_verify))
    )
    try:
        with opener.open(urllib.request.Request(url, method="GET"), timeout=20) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()
    except (urllib.error.URLError, OSError, http.client.HTTPException):
        return None, {}, b""


def _site_root(ctx, bucket: str) -> str:
    """The first documented website host form for the bucket that answers HTTP at all."""
    forms = ctx.s3_website_urls(
        [f"http://{bucket}.s3-website-{ctx.region}.amazonaws.com",
         f"http://{bucket}.s3-website.{ctx.region}.amazonaws.com"],
        bucket,
    )
    for form in forms:
        if _fetch(ctx, f"{form}/")[0] is not None:
            return form
    raise AssertionError(f"none of the website host forms answered for the bucket: {forms!r}")


def _await_status(ctx, url: str, want: int, cap_s: float = 180.0):
    """Poll an anonymous GET of ``url`` until it answers ``want``; raise with the last answer."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        status, headers, body = _fetch(ctx, url)
        if status == want:
            return headers, body
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{url} still answered {status} {_page_error(body)!r} after "
                f"{cap:.0f}s, expected {want}"
            )
        time.sleep(2)


def _page_error(body: bytes):
    """(Code, Message) named on a website endpoint's HTML error page; None where it names none."""
    text = body.decode("utf-8", "replace")
    code = re.search(r"Code: ([A-Za-z]+)<", text)
    message = re.search(r"Message: ([^<]*)<", text)
    return (code.group(1) if code else None, message.group(1) if message else None)


def _empty_and_drop(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """Without anonymous ListBucket a missing key on a private site answers 403, so a rule on
    HttpErrorCodeReturnedEquals 404 never redirects it while the same rule on 403 does.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/how-to-page-redirect.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/CustomErrorDocSupport.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-webcode-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key="index.html", Body=b"<p>home</p>", ContentType="text/html")
    s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration={
        "IndexDocument": {"Suffix": "index.html"},
        "RoutingRules": [
            {"Condition": {"KeyPrefixEquals": "lost/", "HttpErrorCodeReturnedEquals": "404"},
             "Redirect": {"ReplaceKeyPrefixWith": "found/"}},
            {"Condition": {"KeyPrefixEquals": "members/", "HttpErrorCodeReturnedEquals": "403"},
             "Redirect": {"ReplaceKeyPrefixWith": "signin/"}},
        ],
    })
    root = _site_root(ctx, bucket)

    # Control: the 403-conditioned rule proves rules are live and that the refusal is a 403.
    headers, _ = _await_status(ctx, f"{root}/members/area.html", 301)
    location = urllib.parse.urlsplit(headers.get("location", ""))
    assert location.path == "/signin/area.html", (
        f"the 403 rule redirected to {headers.get('location')!r}, expected path /signin/area.html"
    )

    status, headers, body = _fetch(ctx, f"{root}/lost/page.html")
    assert "location" not in headers, (
        f"the 404 rule redirected a key the private site answers 403 for: {headers.get('location')!r}"
    )
    assert (status, _page_error(body)) == (403, _DENIED), (
        f"GET /lost/page.html answered {status} {_page_error(body)!r}, expected 403 {_DENIED!r}"
    )
    missing = s3.list_objects_v2(Bucket=bucket, Prefix="lost/")["KeyCount"]
    assert missing == 0, f"the bucket holds {missing} key(s) under lost/, expected none"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
