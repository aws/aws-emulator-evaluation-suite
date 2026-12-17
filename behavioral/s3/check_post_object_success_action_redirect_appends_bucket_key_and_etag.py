"""post-object-success-action-redirect-appends-bucket-key-and-etag."""
from __future__ import annotations

import hashlib
import ssl
import urllib.error
import urllib.parse
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-object-success-action-redirect-appends-bucket-key-and-etag"
GROUP = "post-object-form-upload"
SERVICES = ["s3"]

_LANDING = "https://example.com/upload-done"
_KEY = "receipts/form-entry-31.txt"
_CONTENT = b"form receipt thirty-one: two lines of text\nsecond line\n"


def _tls(verify) -> ssl.SSLContext:
    """A TLS context honouring ``verify`` (True, False or a CA bundle path)."""
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


class _KeepRedirect(urllib.request.HTTPRedirectHandler):
    """Hands a 3xx back to the caller instead of following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _post_form(ctx, url: str, fields: dict, content: bytes):
    """POST a multipart/form-data upload; returns (status, headers, body) without following 3xx."""
    boundary = uuid.uuid4().hex
    parts = []
    for name, value in fields.items():
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'
            .encode("utf-8")
        )
    parts.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="entry.txt"\r\n'
        "Content-Type: text/plain\r\n\r\n".encode("utf-8") + content + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    request = urllib.request.Request(
        url, data=b"".join(parts), method="POST",
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=_tls(ctx.http_verify)), _KeepRedirect()
    )
    try:
        with opener.open(request, timeout=60) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.headers, err.read()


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


def _new_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-postredir-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A form upload naming success_action_redirect answers 303 to that URL with the bucket, key and
    the stored object's ETag appended, so a browser lands on a page that knows what it uploaded.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/developerguide/HTTPPOSTForms.html
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3)

    post = s3.generate_presigned_post(
        Bucket=bucket, Key=_KEY,
        Fields={"success_action_redirect": _LANDING},
        Conditions=[{"success_action_redirect": _LANDING}],
        ExpiresIn=900,
    )
    status, headers, body = _post_form(ctx, _form_url(ctx, bucket), post["fields"], _CONTENT)
    assert status == 303, f"the form upload answered {status}, expected 303: {body[:300]!r}"

    location = headers.get("Location")
    assert location, f"the 303 carried no Location header; headers were {dict(headers)!r}"
    target = urllib.parse.urlsplit(location)
    landing = urllib.parse.urlsplit(_LANDING)
    assert (target.scheme, target.netloc, target.path) == (
        landing.scheme, landing.netloc, landing.path
    ), f"the redirect went to {location!r}, not to the form's {_LANDING!r}"

    query = urllib.parse.parse_qs(target.query, strict_parsing=True)
    expected_etag = '"' + hashlib.md5(_CONTENT).hexdigest() + '"'
    assert query == {"bucket": [bucket], "key": [_KEY], "etag": [expected_etag]}, (
        f"the redirect query was {query!r}, expected bucket={bucket!r}, key={_KEY!r}, "
        f"etag={expected_etag!r}"
    )

    head = s3.head_object(Bucket=bucket, Key=_KEY)
    assert head["ETag"] == expected_etag, (
        f"HeadObject reports ETag {head['ETag']!r}; the redirect named {expected_etag!r}"
    )
    stored = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert stored == _CONTENT, f"the stored object holds {stored!r}, expected {_CONTENT!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
