"""signed-iso-8859-1-header-bytes-are-signed-as-sent-and-stored."""
from __future__ import annotations

import datetime
import hashlib
import hmac
import http.client
import ssl
import urllib.parse
from xml.etree import ElementTree

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "signed-iso-8859-1-header-bytes-are-signed-as-sent-and-stored"
GROUP = "sigv4-header-values"
SERVICES = ["s3"]

_SIGNATURE_MESSAGE = (
    "The request signature we calculated does not match the signature you provided. "
    "Check your key and signing method."
)


def _delete_bucket(s3, bucket):
    """Delete every object in ``bucket``, then the bucket; anything but not-found raises."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _new_bucket(ctx, s3):
    """A fresh, tagged bucket in the run's region whose teardown is registered at once."""
    name = ctx.unique_name("sim2real-behav-hdr-")
    s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _signed_put(ctx, s3, bucket, key, body, extra, as_utf8):
    """PUT ``body`` with ``extra`` headers, SigV4-signed by hand (the canonical request hashed as the bytes sent, or as UTF-8 when ``as_utf8``); values go
    on the wire as ISO-8859-1 bytes. Returns (status, body)."""
    endpoint = urllib.parse.urlsplit(ctx.service_url(f"https://s3.{ctx.region}.amazonaws.com"))
    frozen = s3._request_signer._credentials.get_frozen_credentials()
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    path = urllib.parse.quote(f"/{bucket}/{key}", safe="/~")
    headers = {"host": endpoint.netloc, "x-amz-date": amz_date,
               "x-amz-content-sha256": hashlib.sha256(body).hexdigest()}
    if frozen.token:
        headers["x-amz-security-token"] = frozen.token
    headers.update({k.lower(): v for k, v in extra.items()})
    names = sorted(headers)
    canonical_request = "\n".join([
        "PUT", path, "", "".join(f"{n}:{headers[n].strip()}\n" for n in names),
        ";".join(names), headers["x-amz-content-sha256"],
    ])
    scope = f"{day}/{ctx.region}/s3/aws4_request"
    to_sign = "\n".join([
        "AWS4-HMAC-SHA256", amz_date, scope,
        hashlib.sha256(canonical_request.encode("utf-8" if as_utf8 else "latin-1")).hexdigest(),
    ])
    signing_key = ("AWS4" + frozen.secret_key).encode()
    for part in (day, ctx.region, "s3", "aws4_request"):
        signing_key = hmac.new(signing_key, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(signing_key, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={frozen.access_key}/{scope}, "
        f"SignedHeaders={';'.join(names)}, Signature={signature}"
    )
    verify = ctx.http_verify
    if endpoint.scheme == "https":
        # Always a verifying context: ctx.http_verify is True or the trust bundle's path for an
        # https target, so False never reaches this branch from a supported run.
        context = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
        conn = http.client.HTTPSConnection(endpoint.hostname, endpoint.port, context=context, timeout=60)
    else:
        conn = http.client.HTTPConnection(endpoint.hostname, endpoint.port, timeout=60)
    try:
        conn.putrequest("PUT", path, skip_host=True, skip_accept_encoding=True)
        for name, value in headers.items():
            conn.putheader(name, value)
        conn.putheader("content-length", str(len(body)))
        conn.endheaders(body)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def _error_xml(body):
    """The (Code, Message) of an S3 XML error body."""
    root = ElementTree.fromstring(body)
    return root.findtext("Code"), root.findtext("Message")


def _error_code(fn):
    """The (code, message) ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


_DISPOSITION = 'attachment; filename="r\u00e9sum\u00e9.pdf"'
_AUTHOR = "Jos\u00e9 N\u00fa\u00f1ez"
# S3 answers a non-ASCII user metadata value RFC 2047 encoded, as UTF-8.
_AUTHOR_READ = "=?UTF-8?Q?Jos=C3=A9_N=C3=BA=C3=B1ez?="
_BODY = b"%PDF-1.4 sample"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """ISO-8859-1 header bytes are signed as sent: that PutObject is stored, Content-Disposition read
    back as sent and x-amz-meta RFC 2047 encoded; signed over their UTF-8 form it is refused."""
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3)
    extra = {"Content-Type": "application/pdf", "Content-Disposition": _DISPOSITION,
             "x-amz-meta-author": _AUTHOR}

    status, body = _signed_put(ctx, s3, bucket, "docs/utf8.pdf", _BODY, extra, as_utf8=True)
    assert status == 403, f"a signature over the UTF-8 form answered {status}: {body[:400]!r}"
    got = _error_xml(body)
    assert got == ("SignatureDoesNotMatch", _SIGNATURE_MESSAGE), f"refusal was {got!r}"
    got = _error_code(lambda: s3.head_object(Bucket=bucket, Key="docs/utf8.pdf"))
    assert got == ("404", "Not Found"), f"the refused PutObject left an object: HeadObject {got!r}"

    status, body = _signed_put(ctx, s3, bucket, "docs/sent.pdf", _BODY, extra, as_utf8=False)
    assert status == 200, f"the PutObject signed over the sent bytes answered {status}: {body[:400]!r}"
    head = s3.head_object(Bucket=bucket, Key="docs/sent.pdf")
    got = (head.get("ContentDisposition"), head.get("Metadata"))
    assert got == (_DISPOSITION, {"author": _AUTHOR_READ}), f"HeadObject returned {got!r}"
    obj = s3.get_object(Bucket=bucket, Key="docs/sent.pdf")
    got = (obj.get("ContentDisposition"), obj.get("Metadata"), obj["Body"].read())
    want = (_DISPOSITION, {"author": _AUTHOR_READ}, _BODY)
    assert got == want, f"GetObject returned {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
