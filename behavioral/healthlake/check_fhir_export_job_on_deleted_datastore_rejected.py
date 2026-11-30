"""fhir-export-job-on-deleted-datastore-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fhir-export-job-on-deleted-datastore-rejected"
GROUP = "lifecycle"
SERVICES = ["healthlake"]

# Provisioning, one export and the datastore's deletion each run asynchronously.
_BUDGET_S = 1700
_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_FINISHED = {"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "CANCEL_COMPLETED", "CANCEL_FAILED"}


def _undo_unless_gone(undo, *gone_codes: str):
    """Wrap ``undo`` so only the named not-found codes are swallowed; every other failure raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {answer!r}")


def _settle(ctx, probe, finished, label: str):
    """Re-read ``probe()`` with backoff until ``finished`` holds, within the check's time left."""
    remaining = ctx.time_left()
    stop = time.monotonic() + min(_BUDGET_S, remaining - 30 if remaining else _BUDGET_S)
    pause = 2.0
    seen = probe()
    while not finished(seen):
        if time.monotonic() > stop:
            raise AssertionError(f"{label} did not settle in time; last seen {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
        seen = probe()
    return seen


def _datastore_state(healthlake, datastore_id: str) -> str:
    try:
        return healthlake.describe_fhir_datastore(DatastoreId=datastore_id)["DatastoreProperties"]["DatastoreStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An export that a datastore accepted while ACTIVE is refused once the datastore is deleted,
    and the refused start leaves nothing under its output prefix.
    """
    healthlake = ctx.client("healthlake")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    iam = ctx.client("iam")

    key = kms.create_key(
        Description="sim2real healthlake deleted-datastore export key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(
        _undo_unless_gone(lambda: kms.schedule_key_deletion(KeyId=key, PendingWindowInDays=7), "NotFoundException")
    )

    bucket = ctx.unique_name("sim2real-hl-gone-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_undo_unless_gone(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _LABEL})

    role_name = ctx.unique_name("sim2real-hl-gone-role-")
    assume = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "healthlake.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(assume), Tags=_LABEL
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo_unless_gone(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:ListBucket", "s3:GetBucketPublicAccessBlock", "s3:GetEncryptionConfiguration"],
                "Resource": f"arn:aws:s3:::{bucket}",
            },
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["kms:DescribeKey", "kms:GenerateDataKey*"], "Resource": key},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="write-exports", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _undo_unless_gone(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="write-exports"), "NoSuchEntity")
    )

    datastore_id = healthlake.create_fhir_datastore(
        DatastoreName=ctx.unique_name("sim2real-hl-gone-ds-"),
        DatastoreTypeVersion="R4",
        ClientToken=str(uuid.uuid4()),
        Tags=_LABEL,
    )["DatastoreId"]
    assert re.fullmatch(r"[0-9a-f]{32}", datastore_id), (
        f"CreateFHIRDatastore returned a DatastoreId of length {len(datastore_id)} that is not 32 lowercase hex digits"
    )

    def _remove_datastore(ds=datastore_id) -> None:
        if _datastore_state(healthlake, ds) not in ("GONE", "DELETED", "DELETING"):
            healthlake.delete_fhir_datastore(DatastoreId=ds)
        _settle(ctx, lambda: _datastore_state(healthlake, ds), lambda s: s in ("GONE", "DELETED"), "datastore teardown")

    ctx.on_cleanup(_remove_datastore)

    state = _settle(
        ctx,
        lambda: _datastore_state(healthlake, datastore_id),
        lambda s: s in ("ACTIVE", "CREATE_FAILED"),
        "datastore provisioning",
    )
    assert state == "ACTIVE", f"datastore settled in {state!r}, expected 'ACTIVE'"

    def export_to(prefix: str):
        return healthlake.start_fhir_export_job(
            DatastoreId=datastore_id,
            OutputDataConfig={"S3Configuration": {"S3Uri": f"s3://{bucket}/{prefix}/", "KmsKeyId": key}},
            DataAccessRoleArn=role_arn,
            ClientToken=str(uuid.uuid4()),
        )

    control = None
    for attempt in range(8):
        try:
            control = export_to("while-active")
            break
        except ClientError as exc:
            # A just-created role can take a few seconds before the service may assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    control_job = control["JobId"]
    assert re.fullmatch(r"[0-9a-f]{32}", control_job), (
        f"StartFHIRExportJob returned a JobId of length {len(control_job)} that is not 32 lowercase hex digits"
    )
    finished = _settle(
        ctx,
        lambda: healthlake.describe_fhir_export_job(DatastoreId=datastore_id, JobId=control_job)[
            "ExportJobProperties"
        ]["JobStatus"],
        lambda s: s in _FINISHED,
        "control export",
    )
    assert finished == "COMPLETED", f"the export on the ACTIVE datastore ended {finished!r}, expected 'COMPLETED'"
    written = [
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="while-active/")
        for o in page.get("Contents", [])
    ]
    assert written, "the completed export on the ACTIVE datastore left no object under its output prefix"

    healthlake.delete_fhir_datastore(DatastoreId=datastore_id)
    final = _settle(
        ctx,
        lambda: _datastore_state(healthlake, datastore_id),
        lambda s: s in ("GONE", "DELETED"),
        "datastore deletion",
    )

    got = _refusal(lambda: export_to("after-delete"))
    assert final == "DELETED", f"the deleted datastore reads {final!r}, expected it still described as 'DELETED'"
    assert got == ("AccessDeniedException", "Specified datastore is not active."), (
        f"starting an export on the datastore after it reached {final!r} answered {got!r}"
    )

    leaked = [
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="after-delete/")
        for o in page.get("Contents", [])
    ]
    assert leaked == [], f"the refused export still wrote {len(leaked)} object(s): {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
