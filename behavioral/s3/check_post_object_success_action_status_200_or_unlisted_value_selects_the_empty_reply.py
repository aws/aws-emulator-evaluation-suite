"""post-object-success-action-status-200-or-unlisted-value-selects-the-empty-reply."""
from __future__ import annotations

import ssl
import urllib.error
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-object-success-action-status-200-or-unlisted-value-selects-the-empty-reply"
GROUP = "post-object-form-upload"
SERVICES = ["s3"]

# success_action_status value sent (None: field absent) -> the status AWS documents for it.
_CASES = (
    ("inbox/status-200.txt", "200", 200),
    ("inbox/status-absent.txt", None, 204),
    ("inbox/status-unlisted.txt", "299", 204),
)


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
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="note.txt"\r\n'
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A form upload answers 200 with an empty body for success_action_status 200, and 204 when the
    field is absent or holds an unlisted value; each upload stores its own file all the same.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/developerguide/HTTPPOSTForms.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-poststatus-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    url = _form_url(ctx, bucket)

    for key, value, expected in _CASES:
        extra = {} if value is None else {"success_action_status": value}
        post = s3.generate_presigned_post(
            Bucket=bucket, Key=key, Fields=dict(extra),
            Conditions=[{"success_action_status": value}] if value is not None else None,
            ExpiresIn=900,
        )
        content = f"upload sent with success_action_status={value}\n".encode("utf-8")
        status, body = _post_form(ctx, url, post["fields"], content)
        assert (status, body) == (expected, b""), (
            f"success_action_status={value!r} answered ({status}, {body[:200]!r}), "
            f"expected ({expected}, b'')"
        )
        stored = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert stored == content, f"{key!r} holds {stored!r}, expected {content!r}"

    listed = sorted(
        obj["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="inbox/")
        for obj in page.get("Contents", [])
    )
    assert listed == sorted(k for k, _, _ in _CASES), f"the bucket lists {listed!r} after the uploads"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
