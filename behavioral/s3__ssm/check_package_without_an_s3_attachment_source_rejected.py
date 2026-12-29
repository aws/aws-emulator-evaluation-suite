"""package-without-an-s3-attachment-source-rejected."""
from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "package-without-an-s3-attachment-source-rejected"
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


def _refusal(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Package document created with no attachment source is refused with
    InvalidParameterValueException and never exists, while the same manifest over the check's own
    S3 prefix becomes an Active package that lists that zip with the object's SHA-256.
    """
    s3, ssm = ctx.client("s3"), ctx.client("ssm")
    bucket = ctx.unique_name("sim2real-xsvc-pkgsrc-").lower()
    control = ctx.unique_name("sim2real-xsvc-pkgok-")
    refused = ctx.unique_name("sim2real-xsvc-pkgnone-")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("install.sh", "echo placed\n")
        zf.writestr("uninstall.sh", "echo cleared\n")
    body = archive.getvalue()
    digest = hashlib.sha256(body).hexdigest()
    manifest = json.dumps({
        "schemaVersion": "2.0", "version": "1.0",
        "packages": {"amazon": {"_any": {"x86_64": {"file": "agent.zip"}}}},
        "files": {"agent.zip": {"checksums": {"sha256": digest}}},
    })

    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="release/agent.zip", Body=body)

    made = ssm.create_document(
        Name=control, Content=manifest, DocumentType="Package", VersionName="1.0",
        Attachments=[{"Key": "SourceUrl",
                      "Values": [f"https://s3.{ctx.region}.amazonaws.com/{bucket}/release"]}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DocumentDescription"]
    ctx.on_cleanup(_teardown(lambda: _settle_then_delete(ssm, control), "InvalidDocument"))
    assert (made["Name"], made["DocumentType"]) == (control, "Package"), (
        f"the control was created as {made['Name']!r} of type {made['DocumentType']!r}")
    deadline = time.monotonic() + 180
    while (doc := ssm.describe_document(Name=control)["Document"])["Status"] == "Creating":
        assert time.monotonic() < deadline, "the control package was still Creating after 180 s"
        time.sleep(2)
    assert doc["Status"] == "Active", (
        f"the control package ended {doc['Status']!r}: {doc.get('StatusInformation')!r}")
    listed = ssm.get_document(Name=control)["AttachmentsContent"]
    assert [(a["Name"], a["Hash"], a["HashType"], a["Size"]) for a in listed] == [
        ("agent.zip", digest, "Sha256", len(body))], f"the control package lists {listed!r}"

    ctx.on_cleanup(_teardown(lambda: _settle_then_delete(ssm, refused), "InvalidDocument"))
    got = _refusal(lambda: ssm.create_document(
        Name=refused, Content=manifest, DocumentType="Package", VersionName="1.0",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    assert got == ("InvalidParameterValueException",
                   "AttachmentsSource not provided in the input request."), (
        f"a package with no attachment source was answered {got!r}")

    absent = _refusal(lambda: ssm.describe_document(Name=refused))
    assert absent == ("InvalidDocument", f"Document with name {refused} does not exist."), (
        f"reading the refused package answered {absent!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
