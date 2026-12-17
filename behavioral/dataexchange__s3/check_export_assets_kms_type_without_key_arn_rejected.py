"""export-assets-kms-type-without-key-arn-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-assets-kms-type-without-key-arn-rejected"
GROUP = "overly-permissive"
SERVICES = ["dataexchange", "s3"]

_ID = re.compile(r"[a-zA-Z0-9]{30,40}")
_READINGS = b"sensor,celsius\nnorth,11.2\nsouth,14.8\n"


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
    """An asset export asking for aws:kms encryption without a KmsKeyArn fails with ValidationException and
    writes no object; with the check's own key it writes the asset encrypted under exactly that key.

    Reference: https://docs.aws.amazon.com/data-exchange/latest/userguide/export-rev-s3-prog.html
    """
    dx = ctx.client("dataexchange")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")

    key = kms.create_key(
        Description="sim2real data exchange export key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(lambda: _retire_key(kms, key_id))
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}", key_arn
    ), f"CreateKey returned an ARN of unexpected form: {key_arn!r}"

    bucket = ctx.unique_name("sim2real-xsvc-dxkms-").lower()
    location = {}
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="incoming/readings.csv", Body=_READINGS)

    data_set_id = dx.create_data_set(
        AssetType="S3_SNAPSHOT",
        Name=ctx.unique_name("sim2real-xsvc-dxkms-"),
        Description="sim2real sensor readings",
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(lambda: _drop_data_set(dx, data_set_id))
    assert _ID.fullmatch(data_set_id), f"data set id {data_set_id!r} is not 30-40 alphanumerics"
    revision_id = dx.create_revision(DataSetId=data_set_id, Comment="readings")["Id"]
    assert _ID.fullmatch(revision_id), f"revision id {revision_id!r} is not 30-40 alphanumerics"
    imported = dx.create_job(
        Type="IMPORT_ASSETS_FROM_S3",
        Details={"ImportAssetsFromS3": {
            "DataSetId": data_set_id,
            "RevisionId": revision_id,
            "AssetSources": [{"Bucket": bucket, "Key": "incoming/readings.csv"}],
        }},
    )
    _run_job(ctx, dx, imported["Id"])
    assets = dx.list_revision_assets(DataSetId=data_set_id, RevisionId=revision_id)["Assets"]
    assert len(assets) == 1, f"the revision holds {len(assets)} assets, expected the one imported"
    asset_id = assets[0]["Id"]
    dx.update_revision(DataSetId=data_set_id, RevisionId=revision_id, Finalized=True)

    target = "sealed/readings.csv"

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

    code, message = _refusal(lambda: _export({"Type": "aws:kms"}))
    assert code == "ValidationException", f"aws:kms without a key was refused with {code!r}"
    assert message == 'The following parameter(s) are not valid: "KmsKeyArn" is required.', (
        f"unexpected refusal message {message!r}"
    )
    landed = _keys(s3, bucket, "sealed/")
    assert landed == [], f"the refused export still wrote objects: {landed!r}"

    _run_job(ctx, dx, _export({"Type": "aws:kms", "KmsKeyArn": key_arn})["Id"])
    landed = _keys(s3, bucket, "sealed/")
    assert landed == [target], f"the keyed export wrote {landed!r}, expected only {target!r}"
    head = s3.head_object(Bucket=bucket, Key=target)
    assert head.get("ServerSideEncryption") == "aws:kms", (
        f"the exported object reports ServerSideEncryption {head.get('ServerSideEncryption')!r}"
    )
    assert head.get("SSEKMSKeyId") == key_arn, (
        "the exported object is encrypted under a key other than the one the export named "
        f"(SSEKMSKeyId present: {bool(head.get('SSEKMSKeyId'))})"
    )
    body = s3.get_object(Bucket=bucket, Key=target)["Body"].read()
    assert body == _READINGS, f"the exported object decrypts to {body!r}, expected {_READINGS!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
