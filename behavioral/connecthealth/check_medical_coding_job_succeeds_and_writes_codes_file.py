"""medical-coding-job-succeeds-and-writes-codes-file."""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "medical-coding-job-succeeds-and-writes-codes-file"
GROUP = "data-plane"
SERVICES = ["connecthealth"]

_NOTE = (
    "Follow-up office visit for type 2 diabetes mellitus without complications. "
    "Fasting glucose readings at home have been stable. Hemoglobin A1c reviewed today. "
    "Continue metformin 500 mg twice daily. Recheck in three months."
)
_ENCOUNTER = {
    "encounterType": "IN_PERSON",
    "encounterReason": "Diabetes follow-up",
    "afterHours": False,
}
_PATIENT = {"sex": "UNKNOWN", "status": "ESTABLISHED", "dateOfBirth": "1970-06-15"}


def _gone(undo, *not_found: str):
    """A cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    """Delete every object in the check's own bucket, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            out = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
            if out.get("Errors"):
                raise AssertionError(f"could not delete objects: {out['Errors']!r}")
    s3.delete_bucket(Bucket=bucket)


def _terminal_job(ctx, ch, domain_id: str, job_id: str) -> dict:
    """Poll GetMedicalCodingJob until the job leaves SUBMITTED and IN_PROGRESS."""
    deadline = time.monotonic() + max(60.0, ctx.time_left() - 90.0)
    while True:
        job = ch.get_medical_coding_job(domainId=domain_id, jobId=job_id)
        if job["jobStatus"] in ("SUCCEEDED", "FAILED"):
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {job['jobStatus']!r} when the wait ran out")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A medical coding job on synthetic clinical text succeeds, echoes its inputs and writes
    medical-codes.json under its job id, where every evidence passage is the input at its offsets.

    Reference: https://docs.aws.amazon.com/connecthealth/latest/userguide/mc-outputs.html
    """
    ch = ctx.client("connecthealth")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mcj-out-")

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 refuses an explicit LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    domain = ch.create_domain(name=ctx.unique_name("sim2real-mcj-dom-"), tags={"sim2real": CHECK})
    domain_id = domain["domainId"]
    ctx.on_cleanup(_gone(lambda: ch.delete_domain(domainId=domain_id), "ResourceNotFoundException"))

    output_path = f"s3://{bucket}/codes/"
    started = ch.start_medical_coding_job(
        domainId=domain_id,
        text=_NOTE,
        encounterContext=_ENCOUNTER,
        patientContext=_PATIENT,
        outputDataConfig={"s3OutputPath": output_path},
        clientToken=ctx.unique_name("sim2real-mcj-tok-"),
    )
    job_id = started["jobId"]
    assert 1 <= len(job_id) <= 36, f"jobId length {len(job_id)} is outside 1..36"
    want_arn = (f"arn:aws:health-agent:{ctx.region}:{ctx.account}:domain/{domain_id}"
                f"/medical-coding-job/{job_id}")
    assert started["jobArn"] == want_arn, f"start jobArn {started['jobArn']!r} != {want_arn!r}"

    job = _terminal_job(ctx, ch, domain_id, job_id)
    assert job["jobStatus"] == "SUCCEEDED", (
        f"job ended {job['jobStatus']!r} with statusDetails {job.get('statusDetails')!r}"
    )
    assert job["jobId"] == job_id and job["jobArn"] == want_arn, (
        f"GetMedicalCodingJob names {job['jobId']!r} / {job['jobArn']!r}, not the started job"
    )
    assert job["text"] == _NOTE, f"echoed text differs: {job['text'][:80]!r}"
    assert job["outputDataConfig"] == {"s3OutputPath": output_path}, (
        f"echoed outputDataConfig {job['outputDataConfig']!r}"
    )
    assert job.get("encounterContext") == _ENCOUNTER, f"echoed encounterContext {job.get('encounterContext')!r}"
    assert job.get("patientContext") == _PATIENT, f"echoed patientContext {job.get('patientContext')!r}"

    want_uri = f"s3://{bucket}/codes/{job_id}/medical-codes.json"
    got_uri = job["medicalCodingOutput"]["uri"]
    assert got_uri == want_uri, f"medicalCodingOutput.uri {got_uri!r} != {want_uri!r}"

    parts = urlsplit(got_uri)
    obj = s3.get_object(Bucket=parts.netloc, Key=parts.path.lstrip("/"))
    assert obj["ContentType"] == "application/json", f"results ContentType {obj['ContentType']!r}"
    codes = json.loads(obj["Body"].read())["medicalCodes"]
    assert isinstance(codes, list) and codes, f"medicalCodes is {codes!r}, expected a non-empty list"

    systems = {c.get("system") for c in codes}
    assert systems <= {"ICD10", "CPT"}, f"code systems {sorted(map(str, systems))!r} outside ICD10/CPT"
    units = [c.get("unit") for c in codes]
    assert all(u == 1 for u in units), f"every code carries unit 1; units were {units!r}"

    passages = [e for c in codes for e in c.get("evidence", [])]
    assert passages, "no code carried an evidence passage"
    for e in passages:
        cut = _NOTE[e["startOffset"]:e["endOffset"]]
        assert cut == e["text"], (
            f"evidence {e['text']!r} is not the note at [{e['startOffset']}:{e['endOffset']}] ({cut!r})"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
