"""private-bucket-website-endpoint-denies-then-reports-no-configuration-after-delete."""

from __future__ import annotations

import http.client
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "private-bucket-website-endpoint-denies-then-reports-no-configuration-after-delete"
GROUP = "website-endpoint"
SERVICES = ["s3"]

_PAGE = b"<!doctype html><title>landing</title><p>served only to signed readers</p>"
_DENIED = ("AccessDenied", "Access Denied")
_NO_SITE = ("NoSuchWebsiteConfiguration", "The specified bucket does not have a website configuration")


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


def _refusal_settled(ctx, read, cap_s: float = 60.0):
    """Repeat ``read`` until it is refused, as bucket configuration deletes settle eventually."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        try:
            got = read()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"the read still succeeded {cap:.0f}s after the delete: {got!r}")
        time.sleep(2)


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
    """A private bucket's website endpoint answers 403 AccessDenied while hosting is configured, and
    404 NoSuchWebsiteConfiguration once DeleteBucketWebsite removes it; signed reads keep working.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/CustomErrorDocSupport.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteBucketWebsite.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-webpriv-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key="index.html", Body=_PAGE, ContentType="text/html")
    signed = s3.get_object(Bucket=bucket, Key="index.html")["Body"].read()
    assert signed == _PAGE, f"a signed GetObject returned {signed[:80]!r}, not the stored page"

    s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration={"IndexDocument": {"Suffix": "index.html"}})
    root = _site_root(ctx, bucket)

    # Hosting is on but nothing grants anonymous read: the endpoint refuses rather than serving.
    _, body = _await_status(ctx, f"{root}/", 403)
    assert _page_error(body) == _DENIED, f"the configured private site's 403 page named {_page_error(body)!r}"
    assert _PAGE not in body, f"the 403 page leaked the private object's bytes: {body[:200]!r}"
    status, _, body = _fetch(ctx, f"{root}/index.html")
    assert (status, _page_error(body)) == (403, _DENIED), (
        f"GET /index.html on the private site answered {status} {_page_error(body)!r}"
    )
    assert _PAGE not in body, f"the private object was served anonymously: {body[:200]!r}"

    s3.delete_bucket_website(Bucket=bucket)
    got = _refusal_settled(ctx, lambda: s3.get_bucket_website(Bucket=bucket))
    assert got == _NO_SITE, f"GetBucketWebsite after the delete answered {got!r}, expected {_NO_SITE!r}"

    _, body = _await_status(ctx, f"{root}/", 404)
    assert _page_error(body) == _NO_SITE, f"the deleted site's 404 page named {_page_error(body)!r}"
    assert _PAGE not in body, f"the 404 page carried the object's bytes: {body[:200]!r}"

    kept = s3.get_object(Bucket=bucket, Key="index.html")["Body"].read()
    assert kept == _PAGE, f"after the website delete a signed read returned {kept[:80]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
