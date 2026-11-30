"""post-object-x-ignore-field-is-not-stored."""

from __future__ import annotations

import ssl
import uuid
import urllib.error
import urllib.request

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-object-x-ignore-field-is-not-stored"
GROUP = "post-policy"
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


def _remove_bucket(s3, bucket: str) -> None:
    """Delete the bucket's objects one by one, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents") or []:
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _tls(verify):
    """An SSL context for the target's verification setting: True, False or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post_upload(ctx, url: str, fields: dict, content: bytes) -> tuple[int, bytes]:
    """Send fields then the file as multipart/form-data; return (status, response body)."""
    edge = "b" + uuid.uuid4().hex
    parts = [
        f'--{edge}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
        for k, v in fields.items()
    ]
    parts.append(
        f'--{edge}\r\nContent-Disposition: form-data; name="file"; filename="note.txt"\r\n'
        "Content-Type: text/plain\r\n\r\n".encode() + content + f"\r\n--{edge}--\r\n".encode()
    )
    request = urllib.request.Request(
        url, data=b"".join(parts), method="POST",
        headers={"Content-Type": f"multipart/form-data; boundary={edge}"},
    )
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A POST upload form field prefixed x-ignore- is dropped: it is stored neither as user metadata
    nor as a tag, while the user metadata and tag set the same form carries are stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-HTTPPOSTConstructPolicy.html
    """
    s3 = ctx.client("s3")
    # Virtual-hosted addressing names the bucket's Regional host, which a new bucket answers at once.
    presigner = ctx.client("s3", config=Config(s3={"addressing_style": "virtual"}))
    bucket = ctx.unique_name("sim2real-behav-postign-")
    params = {"Bucket": bucket}
    # CreateBucket refuses a LocationConstraint of us-east-1, the default Region.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "forms/with-ignored-field.txt"
    content = b"body sent beside an ignored form field"
    tagging = "<Tagging><TagSet><Tag><Key>stage</Key><Value>draft</Value></Tag></TagSet></Tagging>"
    # The form stores one metadata entry and one tag; the x-ignore- field rides beside them.
    signed = presigner.generate_presigned_post(
        Bucket=bucket, Key=key,
        Fields={"x-amz-meta-origin": "form", "tagging": tagging},
        Conditions=[{"x-amz-meta-origin": "form"}, {"tagging": tagging}],
        ExpiresIn=600,
    )
    fields = dict(signed["fields"])
    fields["x-ignore-client-trace"] = "trace-0001"
    status, body = _post_upload(ctx, signed["url"], fields, content)
    assert status == 204, (
        f"a form carrying the field x-ignore-client-trace got {status}: {body[:300]!r}"
    )

    got = s3.get_object(Bucket=bucket, Key=key)
    stored = got["Body"].read()
    assert stored == content, f"the stored object is {stored!r}, expected {content!r}"
    assert got["Metadata"] == {"origin": "form"}, (
        f"stored user metadata is {got['Metadata']!r}; expected only the form's "
        "{'origin': 'form'}, with nothing from the x-ignore- field"
    )
    tag_set = s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]
    assert tag_set == [{"Key": "stage", "Value": "draft"}], (
        f"the uploaded object carries tags {tag_set!r}; expected only the form's stage=draft, "
        "with nothing from the x-ignore- field"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
