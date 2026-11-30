"""cors-wildcard-rule-answers-a-named-origin-for-a-method-its-own-rule-lacks."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cors-wildcard-rule-answers-a-named-origin-for-a-method-its-own-rule-lacks"
GROUP = "cors"
SERVICES = ["s3"]

_NAMED = "https://app.example.com"
_STRANGER = "http://portal.example.org:8443"
_KEY = "page/index.txt"
_NOT_ALLOWED = (
    "AccessForbidden",
    "CORSResponse: This CORS request is not allowed. This is usually because the evalution of "
    "Origin, request method / Access-Control-Request-Method or Access-Control-Request-Headers "
    "are not whitelisted by the resource's CORS spec.",
)


def _make_bucket(ctx, s3) -> str:
    """A fresh tagged bucket in the run region, emptied and deleted at the end."""
    name = ctx.unique_name("sim2real-corsfall-")
    args = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drop_bucket(s3, bucket: str) -> None:
    """Delete the check's one object and then the bucket; absence counts as done."""
    for call in (lambda: s3.delete_object(Bucket=bucket, Key=_KEY),
                 lambda: s3.delete_bucket(Bucket=bucket)):
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise


def _trust(verify) -> ssl.SSLContext:
    """The TLS context that honours ``ctx.http_verify``: a CA bundle path, on, or off."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _preflight(ctx, url: str, origin: str, method: str):
    """(status, lower-cased headers, body) of an OPTIONS preflight sent without credentials."""
    req = urllib.request.Request(
        url, method="OPTIONS",
        headers={"Origin": origin, "Access-Control-Request-Method": method},
    )
    try:
        with urllib.request.urlopen(req, timeout=60, context=_trust(ctx.http_verify)) as resp:
            status, headers, body = resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as err:
        status, headers, body = err.code, err.headers, err.read()
    return status, {k.lower(): v for k, v in headers.items()}, body


def _cors_headers(headers: dict) -> dict:
    return {k: v for k, v in headers.items() if k.startswith("access-control-")}


def _settled(ctx, url: str, budget_s: float):
    """Poll the named origin's GET preflight until the new CORS rules answer it."""
    deadline = time.monotonic() + budget_s
    while True:
        status, headers, body = _preflight(ctx, url, _NAMED, "GET")
        if status == 200 and headers.get("access-control-allow-origin") == _NAMED:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"CORS rules never answered the named origin: {status} {body[:300]!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An AllowedOrigins "*" rule matches any origin, also one an earlier rule names when that
    rule lacks the method; a method no rule allows is still refused 403 for every origin.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ManageCorsUsing.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key=_KEY, Body=b"cross-origin body\n", ContentType="text/plain")
    s3.put_bucket_cors(Bucket=bucket, CORSConfiguration={"CORSRules": [
        {"AllowedOrigins": [_NAMED], "AllowedMethods": ["GET"], "MaxAgeSeconds": 45},
        {"AllowedOrigins": ["*"], "AllowedMethods": ["PUT", "HEAD"], "MaxAgeSeconds": 900},
    ]})
    url = ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{urllib.parse.quote(_KEY)}", bucket, _KEY
    )
    _settled(ctx, url, max(10.0, min(60.0, (ctx.time_left() or 120.0) / 4)))

    status, headers, body = _preflight(ctx, url, _NAMED, "GET")
    want = {"access-control-allow-origin": _NAMED, "access-control-allow-methods": "GET",
            "access-control-max-age": "45", "access-control-allow-credentials": "true"}
    assert (status, _cors_headers(headers)) == (200, want), (
        f"the named origin's GET preflight answered {status} {_cors_headers(headers)!r}, "
        f"expected 200 {want!r}"
    )

    fallthrough = {"access-control-allow-origin": "*", "access-control-allow-methods": "PUT, HEAD",
                   "access-control-max-age": "900"}
    for origin in (_NAMED, _STRANGER):
        status, headers, body = _preflight(ctx, url, origin, "PUT")
        assert (status, _cors_headers(headers)) == (200, fallthrough), (
            f"a PUT preflight from {origin!r} answered {status} {_cors_headers(headers)!r}, "
            f"expected the wildcard rule's 200 {fallthrough!r}"
        )

    for origin in (_NAMED, _STRANGER):
        status, headers, body = _preflight(ctx, url, origin, "DELETE")
        assert status == 403, f"a DELETE preflight from {origin!r} answered {status}: {body[:300]!r}"
        root = ET.fromstring(body)
        got = (root.findtext("Code"), root.findtext("Message"))
        assert got == _NOT_ALLOWED, (
            f"the DELETE preflight from {origin!r} was refused with {got!r}, expected {_NOT_ALLOWED!r}"
        )
        assert _cors_headers(headers) == {}, (
            f"the refused DELETE preflight from {origin!r} carried {_cors_headers(headers)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
