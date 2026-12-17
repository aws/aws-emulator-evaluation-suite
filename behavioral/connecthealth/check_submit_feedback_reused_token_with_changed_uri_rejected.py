"""submit-feedback-reused-token-with-changed-uri-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "submit-feedback-reused-token-with-changed-uri-rejected"
GROUP = "idempotency"
SERVICES = ["connecthealth"]

_NOTE = (
    "Patient reports seasonal allergic rhinitis with nasal congestion and sneezing for two weeks. "
    "No fever. Exam shows pale, swollen nasal turbinates. Start daily intranasal corticosteroid spray."
)
# The account, domain and job ids a token-reuse message names, masked so it grades by its template.
_RUN_IDS = re.compile(r"\b(accountId|domainId|artifactSourceId)=[^,]+?(?=, |\.$)")
_FINAL_CODES = {"medicalCodes": [{"sequence": 0, "system": "ICD10", "name": "J30.2", "unit": 1}]}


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


def _purge_bucket(s3, bucket: str) -> None:
    """Remove the objects this check and the job wrote, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if batch:
            res = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
            if res.get("Errors"):
                raise AssertionError(f"object deletes failed: {res['Errors']!r}")
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _accepted(resp) -> int:
    return resp["ResponseMetadata"]["HTTPStatusCode"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """SubmitFeedback accepts a retry that repeats its clientToken and parameters, refuses that
    token with a different signedArtifactS3Uri, and accepts the changed request under a new token.

    Reference: https://docs.aws.amazon.com/connecthealth/latest/userguide/mc-feedback.html
    """
    ch = ctx.client("connecthealth")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-fbk-")

    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 refuses an explicit LocationConstraint
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_gone(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    domain_id = ch.create_domain(name=ctx.unique_name("sim2real-fbk-dom-"),
                                 tags={"sim2real": CHECK})["domainId"]
    ctx.on_cleanup(_gone(lambda: ch.delete_domain(domainId=domain_id), "ResourceNotFoundException"))

    job_id = ch.start_medical_coding_job(
        domainId=domain_id, text=_NOTE,
        outputDataConfig={"s3OutputPath": f"s3://{bucket}/generated/"},
        clientToken=str(uuid.uuid4()),
    )["jobId"]
    deadline = time.monotonic() + max(60.0, ctx.time_left() - 90.0)
    while True:
        job = ch.get_medical_coding_job(domainId=domain_id, jobId=job_id)
        if job["jobStatus"] in ("SUCCEEDED", "FAILED"):
            break
        assert time.monotonic() < deadline, f"job still {job['jobStatus']!r} when the wait ran out"
        time.sleep(2.0)
    assert job["jobStatus"] == "SUCCEEDED", f"job ended {job['jobStatus']!r}: {job.get('statusDetails')!r}"

    body = json.dumps(_FINAL_CODES).encode()
    for key in ("final/first.json", "final/second.json"):
        s3.put_object(Bucket=bucket, Key=key, Body=body, ContentType="application/json")
    first, second = f"s3://{bucket}/final/first.json", f"s3://{bucket}/final/second.json"

    token = str(uuid.uuid4())

    def submit(uri: str, tok: str):
        return ch.submit_feedback(domainId=domain_id, artifactType="MEDICAL_CODES",
                                  artifactSourceId=job_id, signedArtifactS3Uri=uri,
                                  comments="Coder confirmed the diagnosis.", clientToken=tok)

    status = _accepted(submit(first, token))
    assert status == 202, f"first SubmitFeedback answered HTTP {status}, expected 202"
    status = _accepted(submit(first, token))
    assert status == 202, f"an identical retry answered HTTP {status}, expected 202"

    code, message = _refusal(lambda: submit(second, token))
    got = (code, _RUN_IDS.sub(r"\1=<id>", message))
    want = ("ValidationException",
            "clientToken was already used for a different submission for accountId=<id>, "
            "domainId=<id>, artifactType=MEDICAL_CODES, artifactSourceId=<id>.")
    assert got == want, f"reusing the token with another URI gave {got!r}, expected {want!r}"

    status = _accepted(submit(second, str(uuid.uuid4())))
    assert status == 202, f"the changed request under a new token answered HTTP {status}, expected 202"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
