"""post-object-eq-metadata-condition-mismatch-rejected."""
from __future__ import annotations

import ssl
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-object-eq-metadata-condition-mismatch-rejected"
GROUP = "post-object-form-upload"
SERVICES = ["s3"]

_FIELD = "x-amz-meta-shipment"
_REQUIRED = "shipment-0419"
_OTHER = "shipment-0420"
_CONTENT = b"packing list: 3 crates, 1 pallet\n"


def _tls(verify) -> ssl.SSLContext:
    """A TLS context honouring ``verify`` (True, False or a CA bundle path)."""
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post_form(ctx, url: str, fields: dict, content: bytes):
    """POST a multipart/form-data upload with the file part last; returns (status, body)."""
    boundary = uuid.uuid4().hex
    chunks = [
        f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'
        .encode("utf-8")
        for name, value in fields.items()
    ]
    chunks.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="packing.txt"\r\n'
        "Content-Type: text/plain\r\n\r\n".encode("utf-8") + content + b"\r\n"
    )
    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    request = urllib.request.Request(
        url, data=b"".join(chunks), method="POST",
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    try:
        with urllib.request.urlopen(request, timeout=60, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def _refusal(status: int, body: bytes) -> tuple:
    """(status, Code, Message) of an S3 XML error; raises when the upload was accepted."""
    if status < 300:
        raise AssertionError(f"the upload was expected to be refused but answered {status}: {body!r}")
    root = ET.fromstring(body)
    return status, root.findtext("Code"), root.findtext("Message")


def _head_code(s3, bucket: str, key: str) -> str:
    """HeadObject's error code for ``key``; raises if the object exists."""
    try:
        found = s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"{key!r} exists with metadata {found['Metadata']!r} but should not")


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every object, then the bucket; only NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _form_url(ctx, bucket: str) -> str:
    """The bucket's own Regional address, which a form posts to; the global one answers 307."""
    return ctx.s3_object_url(f"https://{bucket}.s3.{ctx.region}.amazonaws.com/", bucket, "")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A form whose metadata field differs from the policy's eq condition is refused with 403
    AccessDenied quoting that condition and stores nothing; the matching value is stored with it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-HTTPPOSTConstructPolicy.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-posteq-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    url = _form_url(ctx, bucket)

    def form(key: str, value: str) -> dict:
        fields = s3.generate_presigned_post(
            Bucket=bucket, Key=key,
            Conditions=[["eq", f"${_FIELD}", _REQUIRED]],
            ExpiresIn=900,
        )["fields"]
        fields[_FIELD] = value
        return fields

    status, body = _post_form(ctx, url, form("manifests/matching.txt", _REQUIRED), _CONTENT)
    assert status == 204, f"the form with the required {_FIELD} answered {status}: {body!r}"
    head = s3.head_object(Bucket=bucket, Key="manifests/matching.txt")
    assert head["Metadata"] == {"shipment": _REQUIRED}, (
        f"the accepted upload stored metadata {head['Metadata']!r}, expected shipment={_REQUIRED!r}"
    )

    got = _refusal(*_post_form(ctx, url, form("manifests/mismatched.txt", _OTHER), _CONTENT))
    expected = (
        403, "AccessDenied",
        f'Invalid according to Policy: Policy Condition failed: ["eq", "${_FIELD}", "{_REQUIRED}"]',
    )
    assert got == expected, f"a {_FIELD} of {_OTHER!r} was answered {got!r}, expected {expected!r}"

    code = _head_code(s3, bucket, "manifests/mismatched.txt")
    assert code == "404", f"HeadObject on the refused key gave {code!r}, expected '404'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
