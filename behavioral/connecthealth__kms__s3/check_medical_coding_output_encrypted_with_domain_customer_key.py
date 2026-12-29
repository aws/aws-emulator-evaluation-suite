"""medical-coding-output-encrypted-with-domain-customer-key."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "medical-coding-output-encrypted-with-domain-customer-key"
GROUP = "data-plane"
SERVICES = ["connecthealth", "kms", "s3"]

_VISIT_NOTE = (
    "Established patient seen for seasonal allergic rhinitis with nasal congestion and sneezing "
    "for two weeks. No fever. Nasal mucosa pale and swollen on exam. Started fluticasone nasal "
    "spray daily and loratadine 10 mg once daily. Return if symptoms persist."
)
_VISIT = {"encounterType": "IN_PERSON", "encounterReason": "Allergy symptoms", "afterHours": False}
_PERSON = {"sex": "UNKNOWN", "status": "ESTABLISHED", "dateOfBirth": "1984-02-09"}
_DOMAIN_ID = re.compile(r"(hai-|dom-)[a-z0-9]{16,21}")
_JOB_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the resource's own not-found raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion; a key already pending deletion is accepted only on a read."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            out = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
            if out.get("Errors"):
                raise AssertionError(f"objects left in the bucket: {out['Errors']!r}")
    s3.delete_bucket(Bucket=bucket)


def _drop_domain(ctx, ch, domain_id: str) -> None:
    """Delete the domain and wait until GetDomain no longer finds it, so its key outlives it."""
    ch.delete_domain(domainId=domain_id)
    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else max(30.0, min(240.0, left - 30.0)))
    while True:
        try:
            ch.get_domain(domainId=domain_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {domain_id!r} still readable after its delete")
        time.sleep(2.0)


def _new_domain(ctx, ch, label: str, **extra) -> dict:
    out = ch.create_domain(name=ctx.unique_name(f"sim2real-xsvc-mc{label}-"),
                           tags={"sim2real": CHECK}, **extra)
    domain_id = out["domainId"]
    ctx.on_cleanup(_teardown(lambda d=domain_id: _drop_domain(ctx, ch, d),
                             "ResourceNotFoundException"))
    assert _DOMAIN_ID.fullmatch(domain_id), (
        f"CreateDomain returned a domainId off the model pattern: {domain_id!r}"
    )
    return out


def _coded(ctx, ch, domain_id: str, out_path: str) -> dict:
    """Start one coding job and poll it to SUCCEEDED or FAILED."""
    job_id = ch.start_medical_coding_job(
        domainId=domain_id, text=_VISIT_NOTE, encounterContext=_VISIT, patientContext=_PERSON,
        outputDataConfig={"s3OutputPath": out_path},
        clientToken=ctx.unique_name("sim2real-xsvc-mctok-"),
    )["jobId"]
    assert _JOB_ID.fullmatch(job_id), (
        f"StartMedicalCodingJob returned a jobId off the UUID form: {job_id!r}"
    )
    left = ctx.time_left()
    deadline = time.monotonic() + (600.0 if left is None else max(60.0, min(600.0, left - 120.0)))
    while True:
        job = ch.get_medical_coding_job(domainId=domain_id, jobId=job_id)
        if job["jobStatus"] in ("SUCCEEDED", "FAILED"):
            want_arn = (f"arn:aws:health-agent:{ctx.region}:{ctx.account}:domain/{domain_id}"
                        f"/medical-coding-job/{job_id}")
            assert job["jobArn"] == want_arn, "jobArn does not name the domain and job"
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"coding job still {job['jobStatus']!r} at the deadline")
        time.sleep(2.0)


def _check_codes(codes) -> None:
    """Every suggested code has the results-file shape: a unit, and typed optional fields."""
    assert isinstance(codes, list) and codes, f"results hold no codes: {codes!r}"
    named = 0
    for entry in codes:
        assert isinstance(entry, dict), f"a suggested code is not an object: {entry!r}"
        unit = entry.get("unit")
        assert isinstance(unit, int) and not isinstance(unit, bool) and unit >= 1, (
            f"suggested code unit {unit!r}"
        )
        if "system" in entry:
            assert entry["system"] in ("ICD10", "CPT"), f"code system {entry['system']!r}"
        for field in ("name", "description", "version"):
            if field in entry:
                assert isinstance(entry[field], str) and entry[field], (
                    f"suggested code {field} {entry[field]!r}"
                )
        if "confidence" in entry:
            score = entry["confidence"]
            assert isinstance(score, (int, float)) and 0 <= score <= 1, f"confidence {score!r}"
        if "sequence" in entry:
            assert isinstance(entry["sequence"], int) and entry["sequence"] >= 0, (
                f"sequence {entry['sequence']!r}"
            )
        for passage in entry.get("evidence") or []:
            start, end = passage.get("startOffset"), passage.get("endOffset")
            assert isinstance(start, int) and isinstance(end, int), f"evidence {passage!r}"
            assert 0 <= start <= end <= len(_VISIT_NOTE), f"evidence offsets {start}..{end}"
        named += bool(entry.get("name")) and entry.get("system") in ("ICD10", "CPT")
    assert named, "no suggested code names a code in ICD10 or CPT"


def _results(s3, job: dict) -> tuple[dict, list]:
    """HeadObject of the job's results file and the codes read back from it."""
    assert job["jobStatus"] == "SUCCEEDED", (
        f"coding job ended {job['jobStatus']!r}: {job.get('statusDetails')!r}"
    )
    where = urlsplit(job["medicalCodingOutput"]["uri"])
    bucket, key = where.netloc, where.path.lstrip("/")
    head = s3.head_object(Bucket=bucket, Key=key)
    body = json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
    return head, body["medicalCodes"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A domain created with a customer managed key reports it and its coding results are SSE-KMS
    under that key; a domain without one reports an AWS owned key and its results are SSE-S3.

    Reference: https://docs.aws.amazon.com/connecthealth/latest/userguide/mc-outputs.html
    Reference: https://docs.aws.amazon.com/connecthealth/latest/userguide/data-protection.html
    """
    ch = ctx.client("connecthealth")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-mcenc-").lower()
    made = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        made["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**made)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = kms.create_key(Description=f"sim2real {CHECK}",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(_teardown(lambda: _schedule_key_deletion(kms, key_arn), "NotFoundException"))

    keyed = _new_domain(ctx, ch, "cmk", kmsKeyArn=key_arn)
    plain = _new_domain(ctx, ch, "own")

    want_cmk = {"encryptionType": "CUSTOMER_MANAGED_KEY", "kmsKeyArn": key_arn}
    assert keyed["encryptionContext"] == want_cmk, (
        f"CreateDomain encryptionContext {keyed['encryptionContext']!r} != {want_cmk!r}"
    )
    read = ch.get_domain(domainId=keyed["domainId"])
    assert read["encryptionContext"] == want_cmk, (
        f"GetDomain encryptionContext {read['encryptionContext']!r} != {want_cmk!r}"
    )
    plain_read = ch.get_domain(domainId=plain["domainId"])
    assert plain_read["encryptionContext"] == {"encryptionType": "AWS_OWNED_KEY"}, (
        f"GetDomain encryptionContext without a key {plain_read['encryptionContext']!r}"
    )

    head, codes = _results(s3, _coded(ctx, ch, keyed["domainId"], f"s3://{bucket}/cmk/"))
    assert head.get("ServerSideEncryption") == "aws:kms", (
        f"results under the customer key carry ServerSideEncryption "
        f"{head.get('ServerSideEncryption')!r}"
    )
    assert head.get("SSEKMSKeyId") == key_arn, (
        f"results are encrypted under a key other than the domain's: {head.get('SSEKMSKeyId')!r}"
    )
    _check_codes(codes)

    head, codes = _results(s3, _coded(ctx, ch, plain["domainId"], f"s3://{bucket}/own/"))
    assert head.get("ServerSideEncryption") == "AES256", (
        f"results without a customer key carry ServerSideEncryption "
        f"{head.get('ServerSideEncryption')!r}"
    )
    assert "SSEKMSKeyId" not in head, f"SSE-S3 results name a KMS key {head['SSEKMSKeyId']!r}"
    _check_codes(codes)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
