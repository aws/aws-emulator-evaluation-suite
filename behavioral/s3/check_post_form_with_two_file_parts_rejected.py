"""post-form-with-two-file-parts-rejected."""

from __future__ import annotations

import http.client
import ssl
import urllib.parse
import uuid
import xml.etree.ElementTree as ET

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "post-form-with-two-file-parts-rejected"
GROUP = "browser-upload"
SERVICES = ["s3"]


def _tls(verify) -> ssl.SSLContext:
    """A client TLS context honouring the run's verify setting."""
    if verify is False:
        return ssl._create_unverified_context()
    cafile = verify if isinstance(verify, str) and verify else None
    return ssl.create_default_context(cafile=cafile)


def _multipart(fields: dict[str, str], files: list[bytes]) -> tuple[bytes, str]:
    """A form of the signed fields (key first) followed by one `file` part per entry of files."""
    boundary = "f" + uuid.uuid4().hex
    ordered = ["key"] + [name for name in fields if name != "key"]
    chunks = [
        f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{fields[name]}\r\n'
        .encode()
        for name in ordered
    ]
    for index, data in enumerate(files):
        chunks.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
            f'filename="part{index}.bin"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode()
            + data
            + b"\r\n"
        )
    chunks.append(f"--{boundary}--\r\n".encode())
    return b"".join(chunks), boundary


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


def _refusal(payload: bytes) -> tuple[str | None, str | None]:
    """Code and Message of an S3 error document."""
    root = ET.fromstring(payload)
    return root.findtext("Code"), root.findtext("Message")


def _missing(s3, bucket: str, key: str) -> str:
    """The code HeadObject answers for an absent key; raises when the key exists."""
    try:
        meta = s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"{key!r} exists with {meta.get('ContentLength')!r} bytes")


def _remove_bucket(s3, bucket: str) -> None:
    """Empty, then delete the bucket; NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            batch = [{"Key": o["Key"]} for o in page.get("Contents") or []]
            if batch:
                left = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch}).get("Errors")
                if left:
                    raise AssertionError(f"DeleteObjects left {left!r}")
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
    """A browser POST upload carries exactly one file: a form with two `file` parts is refused and
    stores nothing, while the same signed fields with one part upload its bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-HTTPPOSTForms.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-postpair-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    first, second = b"first part bytes\n", b"second part bytes\n"

    pair_key = "two-parts.bin"
    signed = s3.generate_presigned_post(Bucket=bucket, Key=pair_key, ExpiresIn=600)
    body, boundary = _multipart(signed["fields"], [first, second])
    status, payload = _send(ctx, signed["url"], body, boundary)
    assert status == 400, f"a two-file form answered {status}: {payload[:300]!r}"
    code, message = _refusal(payload)
    assert code == "InvalidArgument", f"code was {code!r} ({message!r})"
    assert message == "POST requires exactly one file upload per request.", (
        f"message was {message!r}"
    )
    absent = _missing(s3, bucket, pair_key)
    assert absent == "404", f"HeadObject on the refused key answered {absent!r}"

    single_key = "one-part.bin"
    signed = s3.generate_presigned_post(Bucket=bucket, Key=single_key, ExpiresIn=600)
    body, boundary = _multipart(signed["fields"], [first])
    status, payload = _send(ctx, signed["url"], body, boundary)
    assert status == 204, f"a one-file form answered {status}: {payload[:300]!r}"
    stored = s3.get_object(Bucket=bucket, Key=single_key)["Body"].read()
    assert stored == first, f"the one-file upload stored {stored!r}"

    keys = {
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for o in page.get("Contents") or []
    }
    assert keys == {single_key}, f"the bucket lists {sorted(keys)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
