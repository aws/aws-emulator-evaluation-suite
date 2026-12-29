"""package-attachment-still-downloads-after-its-s3-source-object-is-deleted."""
from __future__ import annotations

import hashlib
import io
import json
import ssl
import time
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "package-attachment-still-downloads-after-its-s3-source-object-is-deleted"
GROUP = "distributor"
SERVICES = ["s3", "ssm"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch})
    s3.delete_bucket(Bucket=bucket)


def _settle_then_delete(ssm, name: str) -> None:
    """Wait while the package is still being built from S3, then delete it."""
    deadline = time.monotonic() + 180
    while ssm.describe_document(Name=name)["Document"]["Status"] in ("Creating", "Updating"):
        if time.monotonic() > deadline:
            raise AssertionError(f"package {name} was still being built after 180 s")
        time.sleep(2)
    ssm.delete_document(Name=name)


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _fetch(ctx, url: str) -> bytes:
    """GET the attachment URL the package published and return its bytes."""
    with urllib.request.urlopen(ctx.endpoint_url(url), timeout=60,
                                context=_ssl_context(ctx.http_verify)) as resp:
        assert resp.status == 200, f"the attachment URL answered HTTP {resp.status}"
        return resp.read()


def _attachment(ssm, name: str) -> dict:
    """The package's single attachment entry from GetDocument."""
    listed = ssm.get_document(Name=name)["AttachmentsContent"]
    assert len(listed) == 1, f"the package lists {len(listed)} attachments: {listed!r}"
    return listed[0]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A package copies its zip out of the source bucket: the URL GetDocument returns serves the
    uploaded bytes, and still serves them after the source object is deleted from S3.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/distributor-working-with-packages-version.html
    """
    s3, ssm = ctx.client("s3"), ctx.client("ssm")
    bucket = ctx.unique_name("sim2real-xsvc-pkgcopy-").lower()
    package = ctx.unique_name("sim2real-xsvc-pkgcopy-")
    key = "drop/tool.zip"
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("install.sh", f"echo {package} in\n")
        zf.writestr("uninstall.sh", f"echo {package} out\n")
    body = archive.getvalue()
    digest = hashlib.sha256(body).hexdigest()

    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=key, Body=body)

    ssm.create_document(
        Name=package, DocumentType="Package", VersionName="1.0",
        Content=json.dumps({
            "schemaVersion": "2.0", "version": "1.0",
            "packages": {"amazon": {"_any": {"x86_64": {"file": "tool.zip"}}}},
            "files": {"tool.zip": {"checksums": {"sha256": digest}}},
        }),
        Attachments=[{"Key": "SourceUrl",
                      "Values": [f"https://s3.{ctx.region}.amazonaws.com/{bucket}/drop"]}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _settle_then_delete(ssm, package), "InvalidDocument"))
    deadline = time.monotonic() + 180
    while (doc := ssm.describe_document(Name=package)["Document"])["Status"] == "Creating":
        assert time.monotonic() < deadline, "the package was still Creating after 180 s"
        time.sleep(2)
    assert doc["Status"] == "Active", (
        f"the package ended {doc['Status']!r}: {doc.get('StatusInformation')!r}")

    before = _attachment(ssm, package)
    assert (before["Name"], before["Hash"], before["HashType"], before["Size"]) == (
        "tool.zip", digest, "Sha256", len(body)), f"the package lists {before!r}"
    served = _fetch(ctx, before["Url"])
    assert hashlib.sha256(served).hexdigest() == digest, (
        f"the attachment URL served {len(served)} bytes that differ from the {len(body)} uploaded")

    s3.delete_object(Bucket=bucket, Key=key)
    try:
        s3.head_object(Bucket=bucket, Key=key)
        raise AssertionError("the source object still answers after its delete")
    except ClientError as exc:
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        assert status == 404, f"reading the deleted source object answered HTTP {status}"

    after = _attachment(ssm, package)
    assert (after["Name"], after["Hash"], after["Size"]) == ("tool.zip", digest, len(body)), (
        f"after the source delete the package lists {after!r}")
    again = _fetch(ctx, after["Url"])
    assert again == body, (
        f"after the source delete the attachment served {len(again)} bytes, not the uploaded zip")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
