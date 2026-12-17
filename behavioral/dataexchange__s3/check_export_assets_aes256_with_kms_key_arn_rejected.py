"""export-assets-aes256-with-kms-key-arn-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-assets-aes256-with-kms-key-arn-rejected"
GROUP = "overly-permissive"
SERVICES = ["dataexchange", "s3"]

_ID = re.compile(r"[a-zA-Z0-9]{30,40}")
_INVOICES = b"invoice,total\nA-100,250.00\nA-101,75.40\n"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _retire_key(kms, key_id):
    """Schedule the key's deletion; an invalid state counts as done only once it reads PendingDeletion."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
        raise


def _drop_bucket(s3, bucket):
    """Empty and delete the bucket; only NoSuchBucket counts as already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_data_set(dx, data_set_id):
    try:
        dx.delete_data_set(DataSetId=data_set_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _run_job(ctx, dx, job_id):
    """Start the job and poll it to COMPLETED; an ERROR state fails with the job's errors."""
    dx.start_job(JobId=job_id)
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        job = dx.get_job(JobId=job_id)
        if job["State"] == "COMPLETED":
            return job
        if job["State"] == "ERROR":
            raise AssertionError(f"job {job['Type']} ended in ERROR: {job.get('Errors')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"job {job['Type']} still {job['State']!r} after {cap:.0f}s")
        time.sleep(2)


def _keys(s3, bucket, prefix):
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(obj["Key"] for page in pages for obj in page.get("Contents", []))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An asset export asking for AES256 while naming a KmsKeyArn fails with ValidationException and writes
    nothing; AES256 alone writes an SSE-S3 object even into a bucket whose default is SSE-KMS.

    Reference: https://docs.aws.amazon.com/data-exchange/latest/userguide/export-rev-s3-prog.html
    """
    dx = ctx.client("dataexchange")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")

    key = kms.create_key(
        Description="sim2real bucket default key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(lambda: _retire_key(kms, key_id))
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}", key_arn
    ), f"CreateKey returned an ARN of unexpected form: {key_arn!r}"

    bucket = ctx.unique_name("sim2real-xsvc-dxaes-").lower()
    location = {}
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={"Rules": [{
            "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn},
        }]},
    )
    s3.put_object(Bucket=bucket, Key="billing/invoices.csv", Body=_INVOICES)
    default_sse = s3.head_object(Bucket=bucket, Key="billing/invoices.csv").get("ServerSideEncryption")
    assert default_sse == "aws:kms", f"the bucket default encrypted a plain upload as {default_sse!r}"

    data_set_id = dx.create_data_set(
        AssetType="S3_SNAPSHOT",
        Name=ctx.unique_name("sim2real-xsvc-dxaes-"),
        Description="sim2real invoices",
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(lambda: _drop_data_set(dx, data_set_id))
    assert _ID.fullmatch(data_set_id), f"data set id {data_set_id!r} is not 30-40 alphanumerics"
    revision_id = dx.create_revision(DataSetId=data_set_id, Comment="invoices")["Id"]
    assert _ID.fullmatch(revision_id), f"revision id {revision_id!r} is not 30-40 alphanumerics"
    imported = dx.create_job(
        Type="IMPORT_ASSETS_FROM_S3",
        Details={"ImportAssetsFromS3": {
            "DataSetId": data_set_id,
            "RevisionId": revision_id,
            "AssetSources": [{"Bucket": bucket, "Key": "billing/invoices.csv"}],
        }},
    )
    _run_job(ctx, dx, imported["Id"])
    assets = dx.list_revision_assets(DataSetId=data_set_id, RevisionId=revision_id)["Assets"]
    assert len(assets) == 1, f"the revision holds {len(assets)} assets, expected the one imported"
    asset_id = assets[0]["Id"]
    dx.update_revision(DataSetId=data_set_id, RevisionId=revision_id, Finalized=True)

    target = "archive/invoices.csv"

    def _export(encryption):
        return dx.create_job(
            Type="EXPORT_ASSETS_TO_S3",
            Details={"ExportAssetsToS3": {
                "DataSetId": data_set_id,
                "RevisionId": revision_id,
                "Encryption": encryption,
                "AssetDestinations": [{"AssetId": asset_id, "Bucket": bucket, "Key": target}],
            }},
        )

    code, message = _refusal(lambda: _export({"Type": "AES256", "KmsKeyArn": key_arn}))
    assert code == "ValidationException", f"AES256 with a key ARN was refused with {code!r}"
    assert message == "The following parameter(s) are not valid: Unsupported request parameter(s) were found.", (
        f"unexpected refusal message {message!r}"
    )
    landed = _keys(s3, bucket, "archive/")
    assert landed == [], f"the refused export still wrote objects: {landed!r}"

    _run_job(ctx, dx, _export({"Type": "AES256"})["Id"])
    landed = _keys(s3, bucket, "archive/")
    assert landed == [target], f"the AES256 export wrote {landed!r}, expected only {target!r}"
    head = s3.head_object(Bucket=bucket, Key=target)
    assert head.get("ServerSideEncryption") == "AES256", (
        f"the AES256 export reports ServerSideEncryption {head.get('ServerSideEncryption')!r}, "
        "expected the requested AES256 over the bucket's aws:kms default"
    )
    assert "SSEKMSKeyId" not in head, "the AES256 export is still tied to a KMS key"
    body = s3.get_object(Bucket=bucket, Key=target)["Body"].read()
    assert body == _INVOICES, f"the exported object holds {body!r}, expected {_INVOICES!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
