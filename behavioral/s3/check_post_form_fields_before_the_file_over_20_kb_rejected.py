"""post-form-fields-before-the-file-over-20-kb-rejected."""

from __future__ import annotations

import http.client
import ssl
import urllib.parse
import uuid
import xml.etree.ElementTree as ET

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "post-form-fields-before-the-file-over-20-kb-rejected"
GROUP = "browser-upload"
SERVICES = ["s3"]

# The documented ceiling on a POST form's fields and boundaries, the file's bytes excluded.
_LIMIT = 20 * 1024
_PAD_FIELD = "x-ignore-padding"
_FILE_BYTES = b"payload under a padded form\n"


def _tls(verify) -> ssl.SSLContext:
    """A client TLS context honouring the run's verify setting."""
    if verify is False:
        return ssl._create_unverified_context()
    cafile = verify if isinstance(verify, str) and verify else None
    return ssl.create_default_context(cafile=cafile)


def _form(fields: dict[str, str], pre_file_len: int) -> tuple[bytes, str, int]:
    """A multipart body whose bytes before the file content total exactly ``pre_file_len``.

    The padding goes in an x-ignore- field, which the POST policy does not have to cover.
    """
    boundary = "b" + uuid.uuid4().hex
    ordered = ["key"] + [name for name in fields if name != "key"]
    head = b"".join(
        f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{fields[name]}\r\n'
        .encode()
        for name in ordered
    )
    pad_open = f'--{boundary}\r\nContent-Disposition: form-data; name="{_PAD_FIELD}"\r\n\r\n'.encode()
    file_open = (
        f'\r\n--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="f.txt"\r\n'
        f"Content-Type: text/plain\r\n\r\n"
    ).encode()
    pad_len = pre_file_len - len(head) - len(pad_open) - len(file_open)
    assert pad_len > 0, f"the signed fields alone take {len(head)} bytes; no room to pad"
    pre_file = head + pad_open + b"p" * pad_len + file_open
    assert len(pre_file) == pre_file_len, f"built {len(pre_file)} pre-file bytes"
    body = pre_file + _FILE_BYTES + f"\r\n--{boundary}--\r\n".encode()
    return body, boundary, len(pre_file)


def _send(ctx, url: str, body: bytes, boundary: str) -> tuple[int, bytes]:
    """POST the form and return (status, body); one 307 to the bucket's regional host is followed."""
    for _ in range(2):
        parts = urllib.parse.urlsplit(url)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if parts.scheme == "https":
            conn = http.client.HTTPSConnection(
                parts.hostname, port, timeout=60, context=_tls(ctx.http_verify)
            )
        else:
            conn = http.client.HTTPConnection(parts.hostname, port, timeout=60)
        try:
            conn.request(
                "POST",
                parts.path or "/",
                body=body,
                headers={
                    "Content-Type": f"multipart/form-data; boundary={boundary}",
                    "Content-Length": str(len(body)),
                },
            )
            resp = conn.getresponse()
            status, payload, location = resp.status, resp.read(), resp.getheader("Location")
        finally:
            conn.close()
        if status != 307 or not location:
            return status, payload
        url = ctx.endpoint_url(location)
    return status, payload


def _xml_error(payload: bytes) -> tuple[str | None, str | None]:
    """Code and Message of an S3 error document."""
    root = ET.fromstring(payload)
    return root.findtext("Code"), root.findtext("Message")


def _head_status(s3, bucket: str, key: str) -> str:
    """The error code HeadObject answers with; raises if the object exists."""
    try:
        found = s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"HeadObject found {key!r}: {found.get('ContentLength')!r} bytes")


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object, then the bucket; NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents") or []]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"DeleteObjects left {errors!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A browser POST form whose fields and boundaries before the file reach exactly 20 KB uploads,
    while one byte more is refused with 400 and stores nothing.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-HTTPPOSTForms.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-postpad-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    at_key, over_key = "at-limit.txt", "over-limit.txt"

    signed = s3.generate_presigned_post(Bucket=bucket, Key=at_key, ExpiresIn=600)
    body, boundary, pre = _form(signed["fields"], _LIMIT)
    status, payload = _send(ctx, signed["url"], body, boundary)
    assert status == 204, f"a form with {pre} pre-file bytes answered {status}: {payload[:300]!r}"
    stored = s3.get_object(Bucket=bucket, Key=at_key)["Body"].read()
    assert stored == _FILE_BYTES, f"the at-limit upload stored {stored!r}"

    signed = s3.generate_presigned_post(Bucket=bucket, Key=over_key, ExpiresIn=600)
    body, boundary, pre = _form(signed["fields"], _LIMIT + 1)
    status, payload = _send(ctx, signed["url"], body, boundary)
    assert status == 400, f"a form with {pre} pre-file bytes answered {status}: {payload[:300]!r}"
    code, message = _xml_error(payload)
    assert code == "MalformedPOSTRequest", f"refusal code was {code!r} ({message!r})"
    assert message == (
        "The body of your POST request is not well-formed multipart/form-data."
    ), (
        f"refusal message was {message!r}"
    )

    missing = _head_status(s3, bucket, over_key)
    assert missing == "404", f"HeadObject on the refused key answered {missing!r}"
    listed = {
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for o in page.get("Contents") or []
    }
    assert listed == {at_key}, f"the bucket lists {sorted(listed)!r} after the refused upload"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
