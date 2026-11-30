"""browser-form-post-sent-url-encoded-rejected."""
from __future__ import annotations

import ssl
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-form-post-sent-url-encoded-rejected"
GROUP = "post-object"
SERVICES = ["s3"]

@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A browser form POST to a bucket is admitted only as multipart/form-data: the same signed
    fields sent url-encoded are refused and store nothing, then succeed once sent as multipart.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-HTTPPOSTForms.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-form-enc-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    control_key, refused_key = "uploads/control.txt", "uploads/refused.txt"
    control_body = f"control {uuid.uuid4().hex}".encode()
    refused_body = f"refused {uuid.uuid4().hex}".encode()

    control = s3.generate_presigned_post(bucket, control_key, ExpiresIn=600)
    status, body = _send(ctx, control["url"], control["fields"], control_body, multipart=True)
    assert status == 204, f"multipart form POST answered {status}, expected 204: {body[:300]!r}"
    stored = s3.get_object(Bucket=bucket, Key=control_key)["Body"].read()
    assert stored == control_body, f"the multipart upload stored {stored!r}, not {control_body!r}"

    form = s3.generate_presigned_post(bucket, refused_key, ExpiresIn=600)
    status, body = _send(ctx, form["url"], form["fields"], refused_body, multipart=False)
    error = _error_fields(body)
    assert (status, error) == (
        405,
        {
            "Code": "MethodNotAllowed",
            "Message": "The specified method is not allowed against this resource.",
            "Method": "POST",
        },
    ), f"a url-encoded form POST answered {status} with {error!r}"
    code = _head_code(s3, bucket, refused_key)
    assert code == "404", f"HeadObject after the refused POST gave {code!r}, expected '404'"

    status, body = _send(ctx, form["url"], form["fields"], refused_body, multipart=True)
    assert status == 204, f"the same fields sent as multipart answered {status}: {body[:300]!r}"
    stored = s3.get_object(Bucket=bucket, Key=refused_key)["Body"].read()
    assert stored == refused_body, f"the resent upload stored {stored!r}, not {refused_body!r}"


def _send(ctx, url, fields, payload: bytes, *, multipart: bool):
    """POST the form fields and file, multipart or url-encoded; one 307 redirect is followed."""
    if multipart:
        boundary = uuid.uuid4().hex
        parts = [
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
            for name, value in fields.items()
        ]
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="f.txt"\r\n'
            f"Content-Type: text/plain\r\n\r\n".encode()
        )
        data = b"".join(parts) + payload + f"\r\n--{boundary}--\r\n".encode()
        content_type = f"multipart/form-data; boundary={boundary}"
    else:
        data = urllib.parse.urlencode({**fields, "file": payload.decode()}).encode()
        content_type = "application/x-www-form-urlencoded"

    def post(where):
        req = urllib.request.Request(
            where, data=data, method="POST", headers={"Content-Type": content_type}
        )
        try:
            with urllib.request.urlopen(req, timeout=60, context=_tls(ctx.http_verify)) as resp:
                return resp.status, resp.read(), None
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), exc.headers.get("Location")

    status, body, location = post(url)
    if status == 307 and location:
        status, body, _ = post(ctx.endpoint_url(location))
    return status, body


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _error_fields(body: bytes) -> dict:
    """Code, Message and Method of an S3 XML error body; raises on any other body."""
    try:
        root = ET.fromstring(body)
    except ET.ParseError as exc:
        raise AssertionError(f"expected an XML error body, got {body[:300]!r}") from exc
    return {name: root.findtext(name) for name in ("Code", "Message", "Method")}


def _head_code(s3, bucket, key) -> str:
    """The error code HeadObject answers; an object that exists raises."""
    try:
        found = s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"{key!r} exists after a refused upload: {found.get('ContentLength')!r} bytes")


def _drop_bucket(s3, bucket):
    """Delete every object and then the bucket; only NoSuchBucket means it is gone already."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
