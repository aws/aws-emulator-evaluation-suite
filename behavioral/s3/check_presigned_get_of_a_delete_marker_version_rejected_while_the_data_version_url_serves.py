"""presigned-get-of-a-delete-marker-version-rejected-while-the-data-version-url-serves."""
from __future__ import annotations

import ssl
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'presigned-get-of-a-delete-marker-version-rejected-while-the-data-version-url-serves'
GROUP = 'versioning'
SERVICES = ['s3']

_KEY = "reports/quarterly.txt"
_BYTES = b"quarterly totals: 1204 units\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the failure is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _purge_versions(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _ssl_context(verify):
    if verify is False:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _fetch(url: str, verify) -> tuple[int, dict, bytes]:
    """GET ``url`` unsigned-by-header; (status, lower-cased headers, body)."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, context=_ssl_context(verify), timeout=60) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A presigned GET naming a delete marker's version id is refused 405 MethodNotAllowed on the
    marker, a presigned GET of the data version still serves its bytes, and removing the marker
    makes the versionless presigned GET serve them again.
    """
    s3 = ctx.client("s3", config=Config(s3={"addressing_style": "path"}))
    bucket = ctx.unique_name("sim2real-behav-psdm-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _purge_versions(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    data_version = s3.put_object(Bucket=bucket, Key=_KEY, Body=_BYTES, ContentType="text/plain")["VersionId"]
    deleted = s3.delete_object(Bucket=bucket, Key=_KEY)
    assert deleted.get("DeleteMarker") is True, f"a versioned DELETE did not report a marker: {deleted!r}"
    marker_version = deleted["VersionId"]
    assert marker_version != data_version, "the delete marker reused the data version's id"

    def presign(**extra) -> str:
        return s3.generate_presigned_url(
            "get_object", Params={"Bucket": bucket, "Key": _KEY, **extra}, ExpiresIn=600
        )

    status, headers, body = _fetch(presign(VersionId=marker_version), ctx.http_verify)
    assert status == 405, f"a presigned GET of the marker's version answered {status}: {body[:300]!r}"
    err = ET.fromstring(body)
    got = (err.findtext("Code"), err.findtext("Message"), err.findtext("Method"), err.findtext("ResourceType"))
    expected = ("MethodNotAllowed", "The specified method is not allowed against this resource.",
                "GET", "DeleteMarker")
    assert got == expected, f"the marker GET was refused with {got!r}, expected {expected!r}"
    marked = (headers.get("x-amz-delete-marker"), headers.get("x-amz-version-id") == marker_version)
    assert marked == ("true", True), (
        f"the 405 carried x-amz-delete-marker {marked[0]!r}; version header names the marker: {marked[1]}"
    )

    status, _, body = _fetch(presign(VersionId=data_version), ctx.http_verify)
    assert (status, body) == (200, _BYTES), (
        f"a presigned GET of the data version answered {status} with {body[:80]!r}, expected its bytes"
    )

    status, headers, body = _fetch(presign(), ctx.http_verify)
    err = ET.fromstring(body)
    got = (status, err.findtext("Code"), err.findtext("Message"), headers.get("x-amz-delete-marker"))
    assert got == (404, "NoSuchKey", "The specified key does not exist.", "true"), (
        f"a versionless presigned GET behind the marker answered {got!r}"
    )

    s3.delete_object(Bucket=bucket, Key=_KEY, VersionId=marker_version)
    status, headers, body = _fetch(presign(), ctx.http_verify)
    assert (status, body, headers.get("x-amz-version-id") == data_version) == (200, _BYTES, True), (
        f"after removing the marker the versionless presigned GET answered {status} with "
        f"{body[:80]!r}; serves the data version: {headers.get('x-amz-version-id') == data_version}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
