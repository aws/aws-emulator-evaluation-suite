"""post-object-cache-control-and-disposition-fields-are-served-on-get."""
from __future__ import annotations

import ssl
import urllib.error
import urllib.request

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-object-cache-control-and-disposition-fields-are-served-on-get"
GROUP = "post-policy"
SERVICES = ["s3"]

_BOUNDARY = "headerformedge"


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


def _drop_bucket(s3, name: str) -> None:
    """Remove every object the check wrote, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        for item in page.get("Contents") or []:
            s3.delete_object(Bucket=name, Key=item["Key"])
    s3.delete_bucket(Bucket=name)


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _submit(ctx, url: str, fields: dict, payload: bytes) -> tuple[int, bytes]:
    """POST a multipart/form-data upload with ``payload`` as the trailing file part."""
    body = b""
    for name, value in fields.items():
        body += (
            f'--{_BOUNDARY}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n'
            f"{value}\r\n"
        ).encode()
    body += (
        f'--{_BOUNDARY}\r\nContent-Disposition: form-data; name="file"; filename="blob.bin"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + payload + f"\r\n--{_BOUNDARY}--\r\n".encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": f"multipart/form-data; boundary={_BOUNDARY}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Cache-Control, Content-Disposition and Content-Type form fields of a browser POST upload are
    stored as the object's headers: GetObject serves them, and a form without them stores none.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/RESTObjectPOST.html
    """
    s3 = ctx.client("s3")
    signer = ctx.client("s3", config=Config(s3={"addressing_style": "virtual"}))
    bucket = ctx.unique_name("sim2real-behav-posthdr-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    def form(key: str, extra: dict, payload: bytes) -> tuple[int, bytes]:
        signed = signer.generate_presigned_post(
            Bucket=bucket, Key=key, Fields=extra,
            Conditions=[{name: value} for name, value in extra.items()], ExpiresIn=600,
        )
        return _submit(ctx, signed["url"], dict(signed["fields"]), payload)

    payload = b"report,total\nq4,42\n"
    wanted = {
        "Cache-Control": "private, max-age=90",
        "Content-Disposition": 'attachment; filename="q4-report.csv"',
        "Content-Type": "text/csv",
    }

    key = "exports/q4.csv"
    status, raw = form(key, wanted, payload)
    assert status == 204, f"the form carrying REST header fields got HTTP {status}: {raw[:300]!r}"
    got = s3.get_object(Bucket=bucket, Key=key)
    served = {
        "Cache-Control": got.get("CacheControl"),
        "Content-Disposition": got.get("ContentDisposition"),
        "Content-Type": got.get("ContentType"),
    }
    assert served == wanted, f"GetObject serves {served!r}, expected the form's fields {wanted!r}"
    body = got["Body"].read()
    assert body == payload, f"the upload reads back as {body!r}, expected {payload!r}"
    assert got["Metadata"] == {}, (
        f"the REST header fields also landed as user metadata: {got['Metadata']!r}"
    )

    plain_key = "exports/plain.csv"
    status, raw = form(plain_key, {}, payload)
    assert status == 204, f"the form without header fields got HTTP {status}: {raw[:300]!r}"
    plain = s3.head_object(Bucket=bucket, Key=plain_key)
    leaked = {k: plain.get(k) for k in ("CacheControl", "ContentDisposition") if k in plain}
    assert leaked == {}, f"an upload without those fields carries {leaked!r}"
    assert plain.get("ContentType") == "binary/octet-stream", (
        f"an upload without a Content-Type field is stored as {plain.get('ContentType')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
