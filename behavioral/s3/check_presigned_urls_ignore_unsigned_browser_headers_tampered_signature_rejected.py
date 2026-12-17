"""presigned-urls-ignore-unsigned-browser-headers-tampered-signature-rejected."""
from __future__ import annotations

import hashlib
import ssl
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "presigned-urls-ignore-unsigned-browser-headers-tampered-signature-rejected"
GROUP = "presigned-url"
SERVICES = ["s3"]

ORIGIN = "https://app.example.com"
BROWSER = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}
MISMATCH = (
    "The request signature we calculated does not match the signature you provided. "
    "Check your key and signing method."
)
CORS_WANT = {
    "access-control-allow-origin": ORIGIN,
    "access-control-allow-methods": "GET, PUT",
    "access-control-expose-headers": "ETag",
    "access-control-max-age": "300",
    "access-control-allow-credentials": "true",
}


def _ssl(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _send(ctx, url: str, method: str, headers: dict, data: bytes | None = None):
    """(status, lower-cased headers, body) of one raw request; an HTTP error status is returned."""
    req = urllib.request.Request(url, method=method, headers=headers, data=data)
    try:
        with urllib.request.urlopen(req, timeout=60, context=_ssl(ctx.http_verify)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


def _cors_headers(headers: dict) -> dict:
    return {k: v for k, v in headers.items() if k.startswith("access-control-")}


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _tamper(url: str) -> str:
    """``url`` with the last hex digit of X-Amz-Signature changed."""
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    out = []
    for k, v in query:
        if k == "X-Amz-Signature":
            v = v[:-1] + ("0" if v[-1] != "0" else "1")
        out.append((k, v))
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(out)))


def _signed_headers(url: str) -> str:
    query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
    return query.get("X-Amz-SignedHeaders", "")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """Presigned PUT and GET URLs signed over host only succeed with unsigned browser headers, with
    and without Origin; Origin adds the CORS rule's headers, and a changed signature is refused 403.
    """
    s3 = ctx.client("s3")
    signer = ctx.client(
        "s3", config=Config(signature_version="s3v4", s3={"addressing_style": "path"})
    )
    bucket = ctx.unique_name("sim2real-presign-")
    key = "upload/report.bin"
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_cors(Bucket=bucket, CORSConfiguration={"CORSRules": [{
        "AllowedOrigins": [ORIGIN], "AllowedMethods": ["GET", "PUT"], "AllowedHeaders": ["*"],
        "ExposeHeaders": ["ETag"], "MaxAgeSeconds": 300,
    }]})

    put_url = signer.generate_presigned_url(
        "put_object", Params={"Bucket": bucket, "Key": key}, ExpiresIn=900
    )
    get_url = signer.generate_presigned_url(
        "get_object", Params={"Bucket": bucket, "Key": key}, ExpiresIn=900
    )
    for name, url in (("PUT", put_url), ("GET", get_url)):
        assert _signed_headers(url) == "host", (
            f"presigned {name} URL signs headers {_signed_headers(url)!r}, expected 'host'"
        )

    with_origin = dict(BROWSER, Origin=ORIGIN, **{"Content-Type": "application/octet-stream"})
    body1 = b"first body sent with an Origin header\n"
    status, headers, raw = _send(ctx, put_url, "PUT", with_origin, body1)
    assert status == 200, f"presigned PUT with browser headers and Origin answered {status}: {raw!r}"
    assert headers.get("etag") == f'"{hashlib.md5(body1).hexdigest()}"', (
        f"presigned PUT returned ETag {headers.get('etag')!r}"
    )
    assert _cors_headers(headers) == CORS_WANT, (
        f"presigned PUT with Origin returned CORS headers {_cors_headers(headers)!r}"
    )

    body2 = b"second body, sent with no Origin header at all\n"
    no_origin = dict(BROWSER, **{"Content-Type": "application/octet-stream"})
    status, headers, raw = _send(ctx, put_url, "PUT", no_origin, body2)
    assert status == 200, f"presigned PUT with browser headers and no Origin answered {status}: {raw!r}"
    assert headers.get("etag") == f'"{hashlib.md5(body2).hexdigest()}"', (
        f"presigned PUT without Origin returned ETag {headers.get('etag')!r}"
    )
    assert _cors_headers(headers) == {}, (
        f"presigned PUT without Origin returned CORS headers {_cors_headers(headers)!r}"
    )

    status, headers, raw = _send(ctx, get_url, "GET", dict(BROWSER, Origin=ORIGIN))
    assert (status, raw) == (200, body2), f"presigned GET with Origin answered {status}: {raw!r}"
    assert _cors_headers(headers) == CORS_WANT, (
        f"presigned GET with Origin returned CORS headers {_cors_headers(headers)!r}"
    )
    status, headers, raw = _send(ctx, get_url, "GET", dict(BROWSER))
    assert (status, raw) == (200, body2), f"presigned GET without Origin answered {status}: {raw!r}"
    assert _cors_headers(headers) == {}, (
        f"presigned GET without Origin returned CORS headers {_cors_headers(headers)!r}"
    )

    body3 = b"third body, under a changed signature\n"
    status, _, raw = _send(ctx, _tamper(put_url), "PUT", with_origin, body3)
    root = ET.fromstring(raw)
    got = (status, root.findtext("Code"), root.findtext("Message"))
    assert got == (403, "SignatureDoesNotMatch", MISMATCH), (
        f"presigned PUT with a changed signature answered {got!r}"
    )
    stored = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert stored == body2, f"after the refused PUT the object holds {stored!r}, expected body2"

    status, _, raw = _send(ctx, _tamper(get_url), "GET", dict(BROWSER, Origin=ORIGIN))
    root = ET.fromstring(raw)
    got = (status, root.findtext("Code"), root.findtext("Message"))
    assert got == (403, "SignatureDoesNotMatch", MISMATCH), (
        f"presigned GET with a changed signature answered {got!r}"
    )
    status, _, raw = _send(ctx, get_url, "GET", dict(BROWSER, Origin=ORIGIN))
    assert (status, raw) == (200, body2), f"the unchanged GET URL then answered {status}: {raw!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
