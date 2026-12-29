"""presigned-put-signed-if-none-match-over-a-live-key-rejected-then-plain-url-replaces-it."""
from __future__ import annotations

import hashlib
import re
import ssl
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'presigned-put-signed-if-none-match-over-a-live-key-rejected-then-plain-url-replaces-it'
GROUP = 'presigned'
SERVICES = ['s3']

_KEY = "uploads/report.txt"
_CONTENT_TYPE = "text/plain"
# A version id is a URL-ready opaque string of at most 1,024 bytes; S3 mints at least 32 characters.
_VERSION_ID = re.compile(r"[A-Za-z0-9._+/=-]{32,1024}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _empty_and_drop(s3, bucket):
    """Delete every version and delete marker in ``bucket``, then the bucket; raise on failure."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _send_put(url, body, headers, verify):
    """PUT ``body`` to ``url`` with no SDK in between: ``(status, lower-cased headers, body)``."""
    req = urllib.request.Request(url, data=body, method="PUT")
    for name, value in headers.items():
        req.add_header(name, value)
    try:
        with urllib.request.urlopen(req, context=_ssl_context(verify), timeout=60) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


def _assert_version_id(version_id, what):
    """Fail unless ``version_id`` has the shape of an S3-minted version id."""
    assert isinstance(version_id, str) and _VERSION_ID.fullmatch(version_id), (
        f"{what} version id {version_id!r} is not a URL-ready id of 32 to 1024 characters"
    )


def _seed(s3, bucket, body):
    """Write the seed object once versioning has reached writes: a write that still lands as
    the null version is removed and sent again, at most 10 times."""
    for attempt in range(10):
        out = s3.put_object(Bucket=bucket, Key=_KEY, Body=body, ContentType=_CONTENT_TYPE)
        if out.get("VersionId") not in (None, "null"):
            return out
        s3.delete_object(Bucket=bucket, Key=_KEY, VersionId="null")
        time.sleep(min(2.0 * (attempt + 1), 10.0))  # poll-interval: versioning propagation backoff
    raise AssertionError("PutObject on a versioning-enabled bucket kept answering the null version")


def _versions(s3, bucket):
    """``{version_id: (etag, is_latest)}`` for ``_KEY``, every page read."""
    found = {}
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=_KEY):
        for v in page.get("Versions", []):
            if v["Key"] == _KEY:
                found[v["VersionId"]] = (v["ETag"], v["IsLatest"])
    return found


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A presigned PUT signed with If-None-Match: * over a live key is refused 412 PreconditionFailed
    and stores nothing; the same URL without the condition replaces the object, answering an MD5
    ETag and a new version id that the version listing and a read of the body agree with.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/PresignedUrlUploadObject.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html
    """
    s3 = ctx.client("s3")
    signer = ctx.client("s3", config=Config(signature_version="s3v4",
                                            s3={"addressing_style": "virtual"},
                                            retries={"max_attempts": 1}))
    bucket = ctx.unique_name("sim2real-psput-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 refuses an explicit LocationConstraint
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    first_body = b"quarterly figures, first draft\n"
    first = _seed(s3, bucket, first_body)
    first_version = first["VersionId"]
    _assert_version_id(first_version, "seed PutObject")
    first_etag = first["ETag"]
    assert first_etag == f'"{hashlib.md5(first_body).hexdigest()}"', (
        f"seed PutObject ETag {first_etag!r} is not the MD5 of the seed body"
    )

    replacement = b"quarterly figures, signed-off revision with totals\n"
    conditional_url = signer.generate_presigned_url(
        "put_object",
        Params={"Bucket": bucket, "Key": _KEY, "ContentType": _CONTENT_TYPE, "IfNoneMatch": "*"},
        ExpiresIn=600,
    )
    status, _, raw = _send_put(conditional_url, replacement,
                               {"Content-Type": _CONTENT_TYPE, "If-None-Match": "*"},
                               ctx.http_verify)
    assert status == 412, f"conditional presigned PUT over a live key answered {status}: {raw[:300]!r}"
    err = ET.fromstring(raw)
    got = (err.findtext("Code"), err.findtext("Message"))
    assert got == ("PreconditionFailed",
                   "At least one of the pre-conditions you specified did not hold"), (
        f"conditional presigned PUT refusal was {got!r}"
    )

    after_refusal = _versions(s3, bucket)
    assert after_refusal == {first_version: (first_etag, True)}, (
        f"the refused upload changed the key's versions: {len(after_refusal)} version(s), "
        f"seed still sole latest: {after_refusal.get(first_version)!r}"
    )
    kept = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert kept == first_body, f"the refused upload changed the stored body to {kept!r}"

    plain_url = signer.generate_presigned_url(
        "put_object",
        Params={"Bucket": bucket, "Key": _KEY, "ContentType": _CONTENT_TYPE},
        ExpiresIn=600,
    )
    status, headers, raw = _send_put(plain_url, replacement, {"Content-Type": _CONTENT_TYPE},
                                     ctx.http_verify)
    assert status == 200, f"plain presigned PUT answered {status}: {raw[:300]!r}"
    assert raw == b"", f"a successful presigned PUT carries no body, got {raw[:300]!r}"
    want_etag = f'"{hashlib.md5(replacement).hexdigest()}"'
    assert headers.get("etag") == want_etag, (
        f"presigned PUT ETag header {headers.get('etag')!r}, expected the body's MD5 {want_etag!r}"
    )
    new_version = headers.get("x-amz-version-id")
    _assert_version_id(new_version, "presigned PUT x-amz-version-id")
    assert new_version != first_version, (
        f"presigned PUT on a versioned bucket answered x-amz-version-id {new_version!r}; "
        f"a new version distinct from the seed's was expected"
    )

    head = s3.head_object(Bucket=bucket, Key=_KEY)
    assert (head["VersionId"], head["ETag"], head["ContentType"], head["ContentLength"]) == (
        new_version, want_etag, _CONTENT_TYPE, len(replacement)), (
        f"current object after the presigned PUT reads etag={head['ETag']!r} "
        f"type={head['ContentType']!r} length={head['ContentLength']!r}, "
        f"version matches header: {head['VersionId'] == new_version}"
    )
    assert headers.get("x-amz-server-side-encryption") == head.get("ServerSideEncryption"), (
        f"PUT answered encryption {headers.get('x-amz-server-side-encryption')!r} but the "
        f"stored object reads {head.get('ServerSideEncryption')!r}"
    )
    stored = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert stored == replacement, f"current body after the presigned PUT is {stored!r}"

    listing = _versions(s3, bucket)
    assert listing == {first_version: (first_etag, False), new_version: (want_etag, True)}, (
        f"version listing after the replacement holds {len(listing)} version(s): "
        f"{sorted(listing.values())!r}"
    )
    older = s3.get_object(Bucket=bucket, Key=_KEY, VersionId=first_version)["Body"].read()
    assert older == first_body, f"the replaced version's body now reads {older!r}"

    owner = s3.get_object_acl(Bucket=bucket, Key=_KEY)["Owner"]["ID"]
    bucket_owner = s3.get_bucket_acl(Bucket=bucket)["Owner"]["ID"]
    assert owner == bucket_owner, "the presigned upload is not owned by the bucket owner"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
