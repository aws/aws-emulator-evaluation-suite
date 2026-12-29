"""post-upload-tagging-field-that-is-not-tagging-xml-rejected-and-stores-nothing."""
from __future__ import annotations

import ssl
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-upload-tagging-field-that-is-not-tagging-xml-rejected-and-stores-nothing"
GROUP = "post-upload-tagging"
SERVICES = ["s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents") or []:
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _form_post(ctx, url: str, fields: dict, payload: bytes) -> tuple[int, bytes]:
    """POST the form fields and then the file part; ``(status, body)`` of the answer."""
    sep = "form" + uuid.uuid4().hex
    chunks = []
    for name, value in fields.items():
        chunks.append(
            f'--{sep}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        )
    chunks.append(
        f'--{sep}\r\nContent-Disposition: form-data; name="file"; filename="upload.bin"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n".encode()
    )
    chunks.append(payload + f"\r\n--{sep}--\r\n".encode())
    req = urllib.request.Request(
        url, data=b"".join(chunks), method="POST",
        headers={"Content-Type": f"multipart/form-data; boundary={sep}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _error(body: bytes) -> tuple[str, str]:
    root = ET.fromstring(body)
    return root.findtext("Code") or "", root.findtext("Message") or ""


def _signed_form(presigner, bucket: str, key: str, tagging: str) -> tuple[str, dict]:
    """A POST policy that permits exactly this ``tagging`` value, so only its content can fail."""
    signed = presigner.generate_presigned_post(
        Bucket=bucket, Key=key, Fields={"tagging": tagging},
        Conditions=[{"tagging": tagging}], ExpiresIn=600,
    )
    return signed["url"], dict(signed["fields"])


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A browser POST upload whose tagging field is a query string rather than a Tagging XML document
    is refused as malformed XML and stores no object; the same form with the XML stores the tags.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-tagging.html
    """
    s3 = ctx.client("s3")
    presigner = ctx.client("s3", config=Config(s3={"addressing_style": "virtual"}))
    bucket = ctx.unique_name("sim2real-posttag-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    payload = b"form payload with tags"
    bad_key = "uploads/query-string-tags.bin"
    url, fields = _signed_form(presigner, bucket, bad_key, "team=blue&tier=gold")
    status, body = _form_post(ctx, url, fields, payload)
    assert status == 400, f"a query-string tagging field got HTTP {status}: {body[:300]!r}"
    got = _error(body)
    assert got == (
        "MalformedXML",
        "The XML you provided was not well-formed or did not validate against our published schema",
    ), f"a query-string tagging field was refused with {got!r}"
    absent = s3.list_objects_v2(Bucket=bucket, Prefix=bad_key).get("KeyCount")
    assert absent == 0, f"the refused upload left {absent!r} object(s) under {bad_key!r}"

    good_key = "uploads/xml-tags.bin"
    document = (
        "<Tagging><TagSet><Tag><Key>team</Key><Value>blue</Value></Tag>"
        "<Tag><Key>tier</Key><Value>gold</Value></Tag></TagSet></Tagging>"
    )
    url, fields = _signed_form(presigner, bucket, good_key, document)
    status, body = _form_post(ctx, url, fields, payload)
    assert status == 204, f"a Tagging XML field got HTTP {status}: {body[:300]!r}"
    stored = s3.get_object(Bucket=bucket, Key=good_key)["Body"].read()
    assert stored == payload, f"the accepted upload stored {stored!r}"
    tag_set = sorted((t["Key"], t["Value"]) for t in
                     s3.get_object_tagging(Bucket=bucket, Key=good_key)["TagSet"])
    assert tag_set == [("team", "blue"), ("tier", "gold")], f"the stored object carries {tag_set!r}"
    listed = sorted(
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for o in page.get("Contents") or []
    )
    assert listed == [good_key], f"the bucket lists {listed!r}, expected only {good_key!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
