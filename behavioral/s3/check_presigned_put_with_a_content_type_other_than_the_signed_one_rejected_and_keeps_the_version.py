"""presigned-put-with-a-content-type-other-than-the-signed-one-rejected-and-keeps-the-version."""
from __future__ import annotations

import hashlib
import ssl
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "presigned-put-with-a-content-type-other-than-the-signed-one-rejected-and-keeps-the-version"
GROUP = "presigned"
SERVICES = ["s3"]

_SIG_MISMATCH = (
    "The request signature we calculated does not match the signature you provided. "
    "Check your key and signing method."
)


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _empty_and_drop(s3, bucket: str) -> None:
    """Remove every version and delete marker, then the bucket; only NoSuchBucket means gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _send(ctx, url: str, body: bytes, content_type: str):
    """PUT ``body`` to ``url`` over plain HTTPS; ``(status, headers, response body)``."""
    req = urllib.request.Request(url, data=body, method="PUT")
    req.add_header("Content-Type", content_type)
    verify = ctx.http_verify
    tls = _ssl_context(verify)
    try:
        with urllib.request.urlopen(req, context=tls, timeout=60) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


def _versions(s3, bucket: str, key: str) -> list[str]:
    ids = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        ids += [v["VersionId"] for v in page.get("Versions", []) if v["Key"] == key]
    return sorted(ids)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A presigned PUT sent with a Content-Type other than the signed one is refused 403
    SignatureDoesNotMatch and adds no version; the signed type stores the body as a new version.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/PresignedUrlUploadObject.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html
    """
    s3 = ctx.client("s3")
    signer = ctx.client("s3", config=Config(signature_version="s3v4",
                                            s3={"addressing_style": "virtual"},
                                            retries={"max_attempts": 1}))
    bucket = ctx.unique_name("sim2real-psct-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop(s3, b))
    s3.create_bucket(**create)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    key = "reports/daily.csv"
    original = b"id,total\n1,10\n"
    first = s3.put_object(Bucket=bucket, Key=key, Body=original, ContentType="text/csv")
    first_version = first["VersionId"]

    url = signer.generate_presigned_url(
        "put_object", Params={"Bucket": bucket, "Key": key, "ContentType": "text/csv"},
        ExpiresIn=600,
    )
    upload = b"id,total\n1,10\n2,25\n"

    status, headers, raw = _send(ctx, url, upload, "application/json")
    assert status == 403, f"PUT with an unsigned Content-Type answered {status}, expected 403"
    assert "x-amz-version-id" not in headers, (
        f"the refused PUT named a version: {headers.get('x-amz-version-id')!r}"
    )
    err = ET.fromstring(raw)
    got = (err.findtext("Code"), err.findtext("Message"))
    assert got == ("SignatureDoesNotMatch", _SIG_MISMATCH), f"refusal was {got!r}"

    after_refusal = _versions(s3, bucket, key)
    assert after_refusal == [first_version], (
        f"after the refused PUT the key holds {len(after_refusal)} version(s), expected only the first"
    )
    still = s3.get_object(Bucket=bucket, Key=key)
    assert still["Body"].read() == original, "the refused PUT changed the current object's body"
    assert still["ContentType"] == "text/csv", f"current Content-Type is {still['ContentType']!r}"

    status, headers, raw = _send(ctx, url, upload, "text/csv")
    assert status == 200, f"PUT with the signed Content-Type answered {status}: {raw[:300]!r}"
    assert raw == b"", f"the accepted PUT carried a body: {raw[:200]!r}"
    want_etag = f'"{hashlib.md5(upload).hexdigest()}"'
    assert headers.get("etag") == want_etag, (
        f"ETag header was {headers.get('etag')!r}, expected the body's MD5 {want_etag!r}"
    )
    new_version = headers.get("x-amz-version-id")
    assert new_version and new_version != first_version, (
        f"the accepted PUT named version {new_version!r}; expected a new version id"
    )

    assert _versions(s3, bucket, key) == sorted([first_version, new_version]), (
        "the key should hold exactly the first version and the one the presigned PUT named"
    )
    current = s3.get_object(Bucket=bucket, Key=key)
    stored = current["Body"].read()
    assert stored == upload, f"current body is {stored!r}, expected the presigned upload"
    assert current["VersionId"] == new_version, "the current version is not the one the PUT named"
    assert current["ContentType"] == "text/csv", f"stored Content-Type {current['ContentType']!r}"
    old_body = s3.get_object(Bucket=bucket, Key=key, VersionId=first_version)["Body"].read()
    assert old_body == original, f"the first version's body became {old_body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
