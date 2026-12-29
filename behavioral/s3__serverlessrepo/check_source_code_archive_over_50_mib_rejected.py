"""source-code-archive-over-50-mib-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import urllib.parse
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "source-code-archive-over-50-mib-rejected"
GROUP = "application-version-limits"
SERVICES = ["s3", "serverlessrepo"]

# The documented ceiling for the archive SourceCodeArchiveUrl names: 50 MB, counted in MiB.
_ARCHIVE_LIMIT = 50 * 1024 * 1024
_VERSION = "1.0.0"
_SAM_BODY = """AWSTemplateFormatVersion: '2010-09-09'
Transform: AWS::Serverless-2016-10-31
Resources:
  Marker:
    Type: AWS::CloudFormation::WaitConditionHandle
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stored_zip(total_bytes: int) -> bytes:
    """An uncompressed ZIP archive of exactly ``total_bytes`` bytes holding one padding entry."""

    def build(payload: int) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as archive:
            archive.writestr("src/padding.bin", b"\x00" * payload)
        return buf.getvalue()

    data = build(total_bytes - len(build(0)))
    assert len(data) == total_bytes, f"built a {len(data)}-byte archive, wanted {total_bytes}"
    return data


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _versions(sar, app_id: str) -> list[str]:
    """Every semantic version of the application, across all pages."""
    found = []
    for page in sar.get_paginator("list_application_versions").paginate(ApplicationId=app_id):
        found.extend(v["SemanticVersion"] for v in page["Versions"])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:endpoint", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """A version whose source archive in S3 is one byte over 50 MiB is refused and not created;
    the same version with an archive of exactly 50 MiB is accepted and served from the
    repository's own copy of that archive.

    Reference: https://docs.aws.amazon.com/serverlessrepo/latest/devguide/applications-applicationid-versions-semanticversion.html
    """
    s3 = ctx.client("s3")
    sar = ctx.client("serverlessrepo")

    bucket = ctx.unique_name("sim2real-xsvc-sarsrc-").lower()
    over_key, at_key = "archives/over-limit.zip", "archives/at-limit.zip"
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)

    def _drop_bucket() -> None:
        for key in (over_key, at_key):
            s3.delete_object(Bucket=bucket, Key=key)
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_drop_bucket, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    # The repository copies the archive with its own service principal, scoped to this account.
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "serverlessrepo.amazonaws.com"},
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))

    app_name = ctx.unique_name("sim2real-xsvc-sarsrc-")
    app_id = sar.create_application(
        Name=app_name,
        Author="sim2real-checks",
        Description="application whose versions carry a source archive",
    )["ApplicationId"]
    ctx.on_cleanup(_teardown(lambda: sar.delete_application(ApplicationId=app_id),
                             "NotFoundException"))
    app_arn = (rf"arn:[^:]+:serverlessrepo:{re.escape(ctx.region)}:{ctx.account}:"
               rf"applications/{re.escape(app_name)}")
    assert re.fullmatch(app_arn, app_id), f"the application was created with id {app_id!r}"

    over_size = _ARCHIVE_LIMIT + 1
    s3.put_object(Bucket=bucket, Key=over_key, Body=_stored_zip(over_size))
    s3.put_object(Bucket=bucket, Key=at_key, Body=_stored_zip(_ARCHIVE_LIMIT))
    heads = {k: s3.head_object(Bucket=bucket, Key=k)["ContentLength"] for k in (over_key, at_key)}
    assert heads == {over_key: over_size, at_key: _ARCHIVE_LIMIT}, (
        f"the archives stored in S3 have sizes {heads!r}"
    )

    got = _refusal(lambda: sar.create_application_version(
        ApplicationId=app_id, SemanticVersion=_VERSION, TemplateBody=_SAM_BODY,
        SourceCodeArchiveUrl=f"s3://{bucket}/{over_key}",
    ))
    assert got == ("BadRequestException",
                   f"Source code archive of size {over_size} exceeds maximum size."), (
        f"an archive of {over_size} bytes was refused with {got!r}"
    )
    after_refusal = _versions(sar, app_id)
    assert after_refusal == [], (
        f"the refused version left versions {after_refusal!r} on the application"
    )

    # The legal neighbour: the identical request naming the archive at exactly the limit.
    created = sar.create_application_version(
        ApplicationId=app_id, SemanticVersion=_VERSION, TemplateBody=_SAM_BODY,
        SourceCodeArchiveUrl=f"s3://{bucket}/{at_key}",
    )
    assert created["SemanticVersion"] == _VERSION, (
        f"the at-limit version was created as {created['SemanticVersion']!r}"
    )
    # The repository keeps its own copy of the archive and answers with a presigned URL to it.
    copy_url = created.get("SourceCodeArchiveUrl") or ""
    copy = urllib.parse.urlsplit(copy_url)
    copy_path = (rf"/{ctx.account}/{re.escape(app_name)}/[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}"
                 r"-[0-9a-f]{12}/assets/source-archive\.zip")
    assert (copy.scheme in ("https", "http") and copy.netloc
            and re.fullmatch(copy_path, copy.path)
            and "X-Amz-Signature" in urllib.parse.parse_qs(copy.query)), (
        f"the at-limit version reports SourceCodeArchiveUrl {copy_url!r}"
    )
    resp = requests.get(ctx.endpoint_url(copy_url), headers={"Range": "bytes=0-3"},
                        verify=ctx.http_verify, timeout=30)
    head = (resp.status_code, resp.headers.get("Content-Range"), resp.content)
    assert head == (206, f"bytes 0-3/{_ARCHIVE_LIMIT}", b"PK\x03\x04"), (
        f"the repository's copy of the archive answers a ranged read with {head!r}"
    )

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    listed = _versions(sar, app_id)
    while listed != [_VERSION] and time.monotonic() < deadline:
        time.sleep(2)
        listed = _versions(sar, app_id)
    assert listed == [_VERSION], f"the application lists versions {listed!r}, expected [{_VERSION!r}]"

    version = sar.get_application(ApplicationId=app_id, SemanticVersion=_VERSION)["Version"]
    read = urllib.parse.urlsplit(version.get("SourceCodeArchiveUrl") or "")
    got_version = (version.get("SemanticVersion"), read.scheme, read.netloc, read.path)
    assert got_version == (_VERSION, copy.scheme, copy.netloc, copy.path), (
        f"GetApplication returned version and archive object {got_version!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
