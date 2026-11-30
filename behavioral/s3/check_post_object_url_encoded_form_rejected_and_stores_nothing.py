"""post-object-url-encoded-form-rejected-and-stores-nothing."""

from __future__ import annotations

import ssl
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-object-url-encoded-form-rejected-and-stores-nothing"
GROUP = "post-object-form"
SERVICES = ["s3"]

_TAG = {"TagSet": [{"Key": "sim2real", "Value": "post-object-enctype"}]}
_BOUNDARY = "formboundary7f3a9c"


def _refusal(fn):
    """(Code, Message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object, then the bucket; only NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _multipart(fields: dict, payload: bytes) -> bytes:
    """A multipart/form-data body: the policy fields first, the file field last."""
    parts = []
    for name, value in fields.items():
        parts.append(f'--{_BOUNDARY}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n'
                     f"{value}\r\n".encode())
    parts.append(f'--{_BOUNDARY}\r\nContent-Disposition: form-data; name="file"; '
                 f'filename="upload.txt"\r\nContent-Type: text/plain\r\n\r\n'.encode())
    parts.append(payload + f"\r\n--{_BOUNDARY}--\r\n".encode())
    return b"".join(parts)


def _send(ctx, url: str, body: bytes, content_type: str):
    """POST ``body`` to the form action; returns (status, response bytes)."""
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": content_type})
    try:
        with urllib.request.urlopen(req, timeout=60, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _xml_error(raw: bytes):
    root = ET.fromstring(raw)
    return root.findtext("Code"), root.findtext("Message"), root.findtext("Method")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A browser POST upload must use the multipart/form-data enclosure type: the same signed
    fields sent url-encoded are refused and store no object, while the multipart form stores it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/HTTPPOSTForms.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-postenc-")
    create = {"Bucket": bucket}
    # us-east-1 is the one region that refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging=_TAG)

    # Path-style forms address the regional endpoint, so a new bucket answers without a redirect.
    signer = ctx.client("s3", config=Config(s3={"addressing_style": "path"}))
    control_key, refused_key = "uploads/multipart.txt", "uploads/urlencoded.txt"
    control = signer.generate_presigned_post(bucket, control_key, ExpiresIn=600)
    status, raw = _send(ctx, control["url"], _multipart(control["fields"], b"multipart bytes"),
                        f"multipart/form-data; boundary={_BOUNDARY}")
    assert status == 204, f"the multipart form must be accepted with 204; got {status} {raw[:300]!r}"
    stored = s3.get_object(Bucket=bucket, Key=control_key)["Body"].read()
    assert stored == b"multipart bytes", f"the multipart upload stored {stored!r}"

    refused = signer.generate_presigned_post(bucket, refused_key, ExpiresIn=600)
    form = urllib.parse.urlencode({**refused["fields"], "file": "url-encoded bytes"}).encode()
    status, raw = _send(ctx, refused["url"], form, "application/x-www-form-urlencoded")
    # A url-encoded body is read as request parameters, so its policy field names a subresource.
    assert status == 405, f"the url-encoded form must be refused with 405; got {status} {raw[:300]!r}"
    got = _xml_error(raw)
    want = ("MethodNotAllowed", "The specified method is not allowed against this resource.", "POST")
    assert got == want, f"the url-encoded form must be refused as {want!r}; got {got!r}"

    absent = _refusal(lambda: s3.get_object(Bucket=bucket, Key=refused_key))
    assert absent == ("NoSuchKey", "The specified key does not exist."), (
        f"the refused form must store nothing at its key; GetObject answered {absent!r}")
    listed = sorted(o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
                    for o in page.get("Contents", []))
    assert listed == [control_key], f"the bucket must hold only the multipart upload; got {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
