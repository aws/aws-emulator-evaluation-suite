"""submit-feedback-job-from-another-domain-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "submit-feedback-job-from-another-domain-rejected"
GROUP = "isolation"
SERVICES = ["connecthealth"]

_NOTE = (
    "Acute visit for uncomplicated urinary tract infection with dysuria and frequency for two days. "
    "Urinalysis positive for leukocyte esterase and nitrites. Prescribed nitrofurantoin for five days."
)
# The run-specific job ARN a not-found message names, masked so the message grades by its template.
_JOB_ARN = re.compile(r"arn:aws:health-agent:\S+/medical-coding-job/\S+(?= does not exist\.$)")


def _undo_unless_gone(undo, *gone_codes: str):
    """Cleanup wrapper: a delete error other than ``gone_codes`` propagates."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _clear_bucket(s3, bucket: str) -> None:
    """Delete everything the check and the job put in the bucket, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            res = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
            if res.get("Errors"):
                raise AssertionError(f"delete_objects reported {res['Errors']!r}")
    s3.delete_bucket(Bucket=bucket)


def _new_domain(ctx, ch, label: str) -> str:
    domain_id = ch.create_domain(name=ctx.unique_name(f"sim2real-xdom-{label}-"),
                                 tags={"sim2real": CHECK})["domainId"]
    ctx.on_cleanup(_undo_unless_gone(lambda: ch.delete_domain(domainId=domain_id),
                                     "ResourceNotFoundException"))
    return domain_id


def _code_and_message(fn) -> tuple[str, str]:
    """The refusal ``fn`` raises as ``(code, message)``; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A finished medical coding job is visible only in its own domain: SubmitFeedback and
    GetMedicalCodingJob naming it under a second domain are refused as not found.

    Reference: https://docs.aws.amazon.com/connecthealth/latest/userguide/mc-feedback.html
    """
    ch = ctx.client("connecthealth")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xdom-")

    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 refuses an explicit LocationConstraint
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_undo_unless_gone(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    home = _new_domain(ctx, ch, "home")
    other = _new_domain(ctx, ch, "other")

    job_id = ch.start_medical_coding_job(
        domainId=home, text=_NOTE,
        outputDataConfig={"s3OutputPath": f"s3://{bucket}/jobs/"},
        clientToken=str(uuid.uuid4()),
    )["jobId"]
    stop = time.monotonic() + max(60.0, ctx.time_left() - 90.0)
    while True:
        status = ch.get_medical_coding_job(domainId=home, jobId=job_id)["jobStatus"]
        if status in ("SUCCEEDED", "FAILED"):
            break
        assert time.monotonic() < stop, f"job still {status!r} when the wait ran out"
        time.sleep(2.0)
    assert status == "SUCCEEDED", f"job in its own domain ended {status!r}"

    key = "signed/final.json"
    s3.put_object(Bucket=bucket, Key=key, ContentType="application/json",
                  Body=json.dumps({"medicalCodes": [{"system": "ICD10", "name": "N39.0"}]}).encode())
    uri = f"s3://{bucket}/{key}"

    def feedback(domain_id: str):
        return ch.submit_feedback(domainId=domain_id, artifactType="MEDICAL_CODES",
                                  artifactSourceId=job_id, signedArtifactS3Uri=uri,
                                  clientToken=str(uuid.uuid4()))

    got = _code_and_message(lambda: feedback(other))
    assert got == ("ResourceNotFoundException", "The medical coding job was not found."), (
        f"feedback naming the job under another domain gave {got!r}"
    )
    code, message = _code_and_message(lambda: ch.get_medical_coding_job(domainId=other, jobId=job_id))
    got = (code, _JOB_ARN.sub("<job-arn>", message))
    want = ("ResourceNotFoundException", "Job <job-arn> does not exist.")
    assert got == want, f"reading the job under another domain gave {got!r}, expected {want!r}"

    seen = ch.get_medical_coding_job(domainId=home, jobId=job_id)["jobStatus"]
    assert seen == "SUCCEEDED", f"the job read in its own domain is {seen!r} after the refusals"
    code = feedback(home)["ResponseMetadata"]["HTTPStatusCode"]
    assert code == 202, f"the same feedback in the job's own domain answered HTTP {code}, expected 202"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
