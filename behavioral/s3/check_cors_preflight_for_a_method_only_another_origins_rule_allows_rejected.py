"""cors-preflight-for-a-method-only-another-origins-rule-allows-rejected."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from xml.etree import ElementTree

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cors-preflight-for-a-method-only-another-origins-rule-allows-rejected"
GROUP = "cors"
SERVICES = ["s3"]

_READER = "https://reader.example.com"
_EDITOR = "https://editor.example.net"
_KEY = "docs/draft.txt"
_REFUSAL_TEXT = (
    "CORSResponse: This CORS request is not allowed. This is usually because the evalution of "
    "Origin, request method / Access-Control-Request-Method or Access-Control-Request-Headers "
    "are not whitelisted by the resource's CORS spec."
)


def _rules(reader_methods: list[str]) -> list[dict]:
    return [
        {"AllowedOrigins": [_READER], "AllowedMethods": reader_methods,
         "AllowedHeaders": ["x-amz-meta-viewer"]},
        {"AllowedOrigins": [_EDITOR], "AllowedMethods": ["PUT", "DELETE"],
         "AllowedHeaders": ["x-amz-meta-editor"]},
    ]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """With one CORS rule per origin, a preflight asking for a method or header that only the
    other origin's rule allows is refused 403; adding the method to its own rule admits it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/cors.html
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key=_KEY, Body=b"first draft\n")
    s3.put_bucket_cors(Bucket=bucket, CORSConfiguration={"CORSRules": _rules(["GET"])})
    url = ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{urllib.parse.quote(_KEY)}", bucket, _KEY
    )

    # Each origin's own method passes, so the refusals below are about the rule, not the bucket.
    status, hdrs, body = _await_status(ctx, url, _READER, "GET", "x-amz-meta-viewer", 200)
    assert hdrs.get("access-control-allow-origin") == _READER, (
        f"reader GET preflight answered {status} with Allow-Origin "
        f"{hdrs.get('access-control-allow-origin')!r}: {body[:200]!r}"
    )
    status, hdrs, body = _await_status(ctx, url, _EDITOR, "DELETE", "x-amz-meta-editor", 200)
    assert hdrs.get("access-control-allow-origin") == _EDITOR, (
        f"editor DELETE preflight answered {status} with Allow-Origin "
        f"{hdrs.get('access-control-allow-origin')!r}: {body[:200]!r}"
    )

    # The reader asks for DELETE, which only the editor's rule lists.
    status, hdrs, body = _preflight(ctx, url, _READER, "DELETE", "x-amz-meta-viewer")
    assert status == 403, f"reader DELETE preflight answered {status}, expected 403: {body[:300]!r}"
    assert _refusal(body) == ("AccessForbidden", _REFUSAL_TEXT, "DELETE", "OBJECT"), (
        f"reader DELETE preflight refusal was {_refusal(body)!r}"
    )
    granted = sorted(k for k in hdrs if k.startswith("access-control-"))
    assert granted == [], f"the refused reader DELETE preflight still carried {granted!r}"

    # The reader asks for its own method with the header only the editor's rule lists.
    status, hdrs, body = _preflight(ctx, url, _READER, "GET", "x-amz-meta-editor")
    assert status == 403, f"reader preflight with the editor header answered {status}: {body[:300]!r}"
    assert _refusal(body) == ("AccessForbidden", _REFUSAL_TEXT, "GET", "OBJECT"), (
        f"reader preflight with the editor header was refused as {_refusal(body)!r}"
    )

    # Effect absent: the refused preflights left the stored rules as they were.
    stored = s3.get_bucket_cors(Bucket=bucket)["CORSRules"]
    reader_methods = [r["AllowedMethods"] for r in stored if r["AllowedOrigins"] == [_READER]]
    assert reader_methods == [["GET"]], f"the reader rule's methods read back as {reader_methods!r}"

    # Restore: once the reader's own rule lists DELETE, the identical preflight is admitted.
    s3.put_bucket_cors(Bucket=bucket, CORSConfiguration={"CORSRules": _rules(["GET", "DELETE"])})
    status, hdrs, body = _await_status(ctx, url, _READER, "DELETE", "x-amz-meta-viewer", 200)
    assert (hdrs.get("access-control-allow-origin"), hdrs.get("access-control-allow-methods")) == (
        _READER, "GET, DELETE"
    ), (
        f"reader DELETE preflight after the rule change answered {status} with "
        f"{ {k: v for k, v in hdrs.items() if k.startswith('access-control-')}!r}"
    )


def _refusal(body: bytes) -> tuple:
    """(Code, Message, Method, ResourceType) of the S3 XML error a refused preflight returns."""
    try:
        root = ElementTree.fromstring(body)
    except ElementTree.ParseError as exc:
        raise AssertionError(f"a refused preflight returned a non-XML body: {body[:300]!r}") from exc
    return tuple(root.findtext(tag) for tag in ("Code", "Message", "Method", "ResourceType"))


def _context_for(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _preflight(ctx, url: str, origin: str, method: str, header: str):
    request = urllib.request.Request(url, method="OPTIONS", headers={
        "Origin": origin, "Access-Control-Request-Method": method,
        "Access-Control-Request-Headers": header,
    })
    try:
        with urllib.request.urlopen(request, timeout=30, context=_context_for(ctx.http_verify)) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def _await_status(ctx, url: str, origin: str, method: str, header: str, want: int):
    """Preflight until it answers ``want``: a CORS configuration write reaches the request path
    after a short delay. Raises quoting the last answer when the wait runs out."""
    stop = time.monotonic() + 45.0
    left = ctx.time_left()
    if left is not None:
        stop = min(stop, time.monotonic() + max(5.0, left / 5))
    while True:
        status, hdrs, body = _preflight(ctx, url, origin, method, header)
        if status == want:
            return status, hdrs, body
        if time.monotonic() >= stop:
            raise AssertionError(
                f"{origin} {method} preflight kept answering {status}, not {want}: {body[:300]!r}"
            )
        time.sleep(2)


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-corsxrule-")
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda: _drop_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
