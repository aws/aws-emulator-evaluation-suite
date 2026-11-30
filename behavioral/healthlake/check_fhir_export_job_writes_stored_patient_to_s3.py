"""fhir-export-job-writes-stored-patient-to-s3."""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
import uuid

import botocore.auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fhir-export-job-writes-stored-patient-to-s3"
GROUP = "data-plane"
SERVICES = ["healthlake"]

# The datastore provisions and the export runs asynchronously; together they take minutes.
_BUDGET_S = 1700
_TAG = [{"Key": "sim2real", "Value": CHECK}]
_JOB_TERMINAL = {"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "CANCEL_COMPLETED", "CANCEL_FAILED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what: str, *, interval_s: float = 2.0):
    """Poll ``read()`` until ``done(value)``, bounded by the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(_BUDGET_S, left - 30 if left else _BUDGET_S)
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: no terminal answer before the deadline; last read {value!r}")
        time.sleep(interval_s)
        interval_s = min(interval_s * 1.5, 20.0)
        value = read()
    return value


def _fhir_call(ctx, healthlake, method: str, url: str, payload: dict | None = None):
    """A SigV4-signed FHIR REST call to the datastore endpoint; returns (status, parsed body)."""
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/fhir+json", "Accept": "application/fhir+json"}
    signed = AWSRequest(method=method, url=url, data=data, headers=headers)
    botocore.auth.SigV4Auth(healthlake._request_signer._credentials, "healthlake", ctx.region).add_auth(signed)
    target, extra = ctx.endpoint_route(url)
    req = urllib.request.Request(target, data=data, headers={**dict(signed.headers), **extra}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        return exc.code, {"error_body": exc.read().decode(errors="replace")[:500]}


def _delete_datastore(ctx, healthlake, datastore_id: str) -> None:
    """Delete the datastore and wait until it reads DELETED or not found."""
    try:
        healthlake.delete_fhir_datastore(DatastoreId=datastore_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def status():
        try:
            return healthlake.describe_fhir_datastore(DatastoreId=datastore_id)["DatastoreProperties"][
                "DatastoreStatus"
            ]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "DELETED"
            raise

    _wait_for(ctx, status, lambda s: s == "DELETED", "datastore deletion")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A FHIR export job writes the Patient stored through the FHIR REST API to the customer's
    S3 prefix as NDJSON, and that Patient is the only one the export of a fresh datastore holds.
    """
    healthlake = ctx.client("healthlake")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    iam = ctx.client("iam")

    key_arn = kms.create_key(
        Description="sim2real healthlake export output key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7), "NotFoundException")
    )

    bucket = ctx.unique_name("sim2real-hl-export-")
    create_args = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})

    role = ctx.unique_name("sim2real-hl-export-role-")
    trust = {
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
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:ListBucket", "s3:GetBucketPublicAccessBlock", "s3:GetEncryptionConfiguration"],
                "Resource": f"arn:aws:s3:::{bucket}",
            },
            {"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["kms:DescribeKey", "kms:GenerateDataKey*"], "Resource": key_arn},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="export-output", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="export-output"), "NoSuchEntity")
    )

    created = healthlake.create_fhir_datastore(
        DatastoreName=ctx.unique_name("sim2real-hl-export-ds-"),
        DatastoreTypeVersion="R4",
        ClientToken=str(uuid.uuid4()),
        Tags=_TAG,
    )
    datastore_id = created["DatastoreId"]
    assert re.fullmatch(r"[0-9a-f]{32}", datastore_id), (
        f"CreateFHIRDatastore returned a DatastoreId of length {len(datastore_id)} that is not 32 lowercase hex digits"
    )
    ctx.on_cleanup(lambda: _delete_datastore(ctx, healthlake, datastore_id))

    props = _wait_for(
        ctx,
        lambda: healthlake.describe_fhir_datastore(DatastoreId=datastore_id)["DatastoreProperties"],
        lambda p: p["DatastoreStatus"] in ("ACTIVE", "CREATE_FAILED"),
        "datastore provisioning",
    )
    assert props["DatastoreStatus"] == "ACTIVE", f"datastore settled in {props['DatastoreStatus']!r}, expected 'ACTIVE'"
    base = props["DatastoreEndpoint"].rstrip("/")

    family = "Exportfamily" + uuid.uuid4().hex[:10]
    status, stored = _fhir_call(
        ctx,
        healthlake,
        "POST",
        f"{base}/Patient",
        {"resourceType": "Patient", "name": [{"family": family, "given": ["Bulk"]}], "gender": "unknown"},
    )
    assert status == 201, f"FHIR create Patient answered {status}, expected 201: {stored!r}"
    patient_id = stored.get("id", "")
    # FHIR R4 id datatype: 1 to 64 letters, digits, '-' or '.'.
    assert re.fullmatch(r"[A-Za-z0-9\-.]{1,64}", patient_id), (
        f"FHIR create Patient returned an id of length {len(patient_id)} outside the FHIR id datatype"
    )

    status, read_back = _fhir_call(ctx, healthlake, "GET", f"{base}/Patient/{patient_id}")
    assert status == 200 and read_back.get("name", [{}])[0].get("family") == family, (
        f"FHIR read of the stored Patient answered {status} with {read_back!r}, expected family {family!r}"
    )

    prefix = "exports/"
    started = None
    for attempt in range(8):
        try:
            started = healthlake.start_fhir_export_job(
                JobName=ctx.unique_name("sim2real-hl-export-job-"),
                DatastoreId=datastore_id,
                OutputDataConfig={"S3Configuration": {"S3Uri": f"s3://{bucket}/{prefix}", "KmsKeyId": key_arn}},
                DataAccessRoleArn=role_arn,
                ClientToken=str(uuid.uuid4()),
            )
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable yet.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    job_id = started["JobId"]
    assert re.fullmatch(r"[0-9a-f]{32}", job_id), (
        f"StartFHIRExportJob returned a JobId of length {len(job_id)} that is not 32 lowercase hex digits"
    )
    assert started["DatastoreId"] == datastore_id, (
        f"StartFHIRExportJob named datastore {started.get('DatastoreId')!r}, expected the one it was given"
    )
    assert started["JobStatus"] in ("SUBMITTED", "QUEUED", "IN_PROGRESS"), (
        f"StartFHIRExportJob answered status {started['JobStatus']!r}"
    )

    job = _wait_for(
        ctx,
        lambda: healthlake.describe_fhir_export_job(DatastoreId=datastore_id, JobId=job_id)["ExportJobProperties"],
        lambda j: j["JobStatus"] in _JOB_TERMINAL,
        "export job",
    )
    assert job["JobStatus"] == "COMPLETED", f"export job ended {job['JobStatus']!r}: {job.get('Message')!r}"

    listed, token = set(), None
    for _ in range(20):
        page = healthlake.list_fhir_export_jobs(DatastoreId=datastore_id, **({"NextToken": token} if token else {}))
        listed |= {j["JobId"] for j in page["ExportJobPropertiesList"]}
        token = page.get("NextToken")
        if not token:
            break
    assert job_id in listed, f"ListFHIRExportJobs for the datastore does not include the export job; got {len(listed)} job(s)"

    keys = [
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
        for o in page.get("Contents", [])
    ]
    assert keys, f"the completed export left no object under s3://{bucket}/{prefix}"
    assert any(k.endswith(".ndjson") for k in keys), (
        f"the export wrote {len(keys)} object(s) under its prefix, none ending in .ndjson"
    )
    exported = []
    for key in keys:
        if key.endswith(".ndjson"):
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()
            exported += [json.loads(line) for line in body.splitlines() if line.strip()]
    patients = [r for r in exported if r.get("resourceType") == "Patient"]
    assert [p["id"] for p in patients] == [patient_id], (
        f"export holds Patient ids {[p.get('id') for p in patients]!r} across {len(keys)} object(s), "
        f"expected exactly the stored one"
    )
    assert patients[0]["name"][0]["family"] == family, (
        f"exported Patient carries family {patients[0]['name'][0].get('family')!r}, expected {family!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
