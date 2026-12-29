"""eb-version-from-a-customer-key-sealed-bundle-rejected."""
from __future__ import annotations

import io
import os
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eb-version-from-a-customer-key-sealed-bundle-rejected"
GROUP = "source-bundle-access"
SERVICES = ["elasticbeanstalk", "s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the given not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bundle(text: str) -> bytes:
    """A zip holding one page whose body is ``text``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.html", text)
    return buf.getvalue()


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_application(eb, app: str) -> None:
    """Delete the application and wait until it no longer lists, so its bucket goes after it."""
    eb.delete_application(ApplicationName=app, TerminateEnvByForce=True)
    deadline = time.monotonic() + 120
    while eb.describe_applications(ApplicationNames=[app])["Applications"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"application {app} still lists 120 s after its delete")
        time.sleep(2)


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {result!r}")


def _labels(eb, app: str) -> set:
    found = set()
    for page in eb.get_paginator("describe_application_versions").paginate(ApplicationName=app):
        found.update(v["VersionLabel"] for v in page["ApplicationVersions"])
    return found


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A source bundle stored with a customer-provided key (SSE-C) cannot be read without that key,
    so CreateApplicationVersion refuses it; the same key re-encrypted with SSE-S3 is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerSideEncryptionCustomerKeys.html
    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/api/API_CreateApplicationVersion.html
    """
    eb = ctx.client("elasticbeanstalk")
    s3 = ctx.client("s3")
    marker = ctx.unique_name("sim2real-xsvc-ssec-")
    bucket = ctx.unique_name("sim2real-xsvc-ebssec-").lower()
    app = ctx.unique_name("sim2real-xsvc-ebssec-app-")

    extra = {}
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": marker}]})
    # New buckets block SSE-C uploads by default; this bucket allows them and blocks only NONE.
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [{
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
        "BlockedEncryptionTypes": {"EncryptionType": ["NONE"]},
    }]})

    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": marker}])
    ctx.on_cleanup(_teardown(lambda: _drop_application(eb, app), "InvalidParameterValue"))

    customer_key = os.urandom(32)
    sealed = {"SSECustomerAlgorithm": "AES256", "SSECustomerKey": customer_key}
    plain_key, sealed_key = "bundles/plain.zip", "bundles/sealed.zip"
    plain_body, sealed_body = _bundle(f"plain {marker}"), _bundle(f"sealed {marker}")
    s3.put_object(Bucket=bucket, Key=plain_key, Body=plain_body)
    put = s3.put_object(Bucket=bucket, Key=sealed_key, Body=sealed_body, **sealed)
    assert put.get("SSECustomerAlgorithm") == "AES256", (
        f"the sealed bundle was not stored under a customer key: {put.get('SSECustomerAlgorithm')!r}")

    # Independent read: without the key S3 itself refuses the object.
    try:
        s3.head_object(Bucket=bucket, Key=sealed_key)
        keyless_status = 200
    except ClientError as exc:
        keyless_status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    assert keyless_status == 400, f"HeadObject without the customer key answered {keyless_status}"

    made = eb.create_application_version(
        ApplicationName=app, VersionLabel="plain",
        SourceBundle={"S3Bucket": bucket, "S3Key": plain_key})["ApplicationVersion"]
    assert made["SourceBundle"] == {"S3Bucket": bucket, "S3Key": plain_key}, (
        f"the control version names {made['SourceBundle']!r}")

    def create_sealed():
        return eb.create_application_version(
            ApplicationName=app, VersionLabel="sealed",
            SourceBundle={"S3Bucket": bucket, "S3Key": sealed_key})

    got = _refusal(create_sealed)
    expected = (
        "InvalidParameterCombination",
        f"Unable to download from S3 location (Bucket: {bucket}  Key: {sealed_key}). "
        f"Reason: Bad Request: S3Bucket={bucket}, S3Key={sealed_key}",
    )
    assert got == expected, f"the sealed bundle's version answered {got!r}, expected {expected!r}"
    labels = _labels(eb, app)
    assert labels == {"plain"}, f"after the refusal the application lists {sorted(labels)!r}"

    # Restore: rewrite the same key with SSE-S3, then the identical request succeeds.
    s3.copy_object(
        Bucket=bucket, Key=sealed_key, CopySource={"Bucket": bucket, "Key": sealed_key},
        CopySourceSSECustomerAlgorithm="AES256", CopySourceSSECustomerKey=customer_key,
        ServerSideEncryption="AES256")
    head = s3.head_object(Bucket=bucket, Key=sealed_key)
    assert head.get("ServerSideEncryption") == "AES256" and "SSECustomerAlgorithm" not in head, (
        f"the rewritten bundle reads encryption {head.get('ServerSideEncryption')!r}, "
        f"customer algorithm {head.get('SSECustomerAlgorithm')!r}")
    restored = create_sealed()["ApplicationVersion"]
    assert restored["SourceBundle"] == {"S3Bucket": bucket, "S3Key": sealed_key}, (
        f"the restored version names {restored['SourceBundle']!r}")
    labels = _labels(eb, app)
    assert labels == {"plain", "sealed"}, f"after the restore the application lists {sorted(labels)!r}"
    body = s3.get_object(Bucket=bucket, Key=sealed_key)["Body"].read()
    assert body == sealed_body, f"the rewritten bundle reads {len(body)} bytes, {len(sealed_body)} written"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
