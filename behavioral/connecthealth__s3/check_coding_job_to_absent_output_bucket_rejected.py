"""coding-job-to-absent-output-bucket-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "coding-job-to-absent-output-bucket-rejected"
GROUP = "validation"
SERVICES = ["connecthealth", "s3"]

_JOB_WAIT_S = 600.0
_NOTE = (
    "New patient with acute low back pain after lifting boxes two days ago. No radiation, "
    "numbness or bowel changes. Paraspinal tenderness at L4 to L5, straight leg raise negative. "
    "Recommended ibuprofen with food, heat and gentle stretching."
)

# DomainId: a hai- or dom- prefix and lowercase alphanumerics, 20 to 25 characters in all.
_DOMAIN_ID = re.compile(r"(?:hai-|dom-)[a-z0-9]{16,21}")


def _started_job_id(ctx, domain_id: str, started: dict) -> str:
    """The jobId of a started job, held to its length bound and to the jobArn naming it."""
    job_id = started["jobId"]
    assert 1 <= len(job_id) <= 36, f"jobId is {len(job_id)} characters long"
    arn_form = (rf"arn:aws[-a-z]*:health-agent:{re.escape(ctx.region)}:{ctx.account}:"
                rf"domain/{re.escape(domain_id)}/medical-coding-job/{re.escape(job_id)}")
    assert re.fullmatch(arn_form, started["jobArn"]), (
        "jobArn does not name this region, account, domain and jobId"
    )
    return job_id


def _teardown(undo, *not_found: str):
    """A cleanup where only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _purge_bucket(s3, bucket: str) -> None:
    """Remove every object the check's bucket holds, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": item["Key"]} for item in page.get("Contents", [])]
        if batch:
            res = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
            if res.get("Errors"):
                raise AssertionError(f"objects left in the bucket: {res['Errors']!r}")
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3, bucket: str) -> None:
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _settled_job(ctx, ch, domain_id: str, job_id: str) -> dict:
    """Read the job until it reaches SUCCEEDED or FAILED."""
    left = ctx.time_left()
    cap = _JOB_WAIT_S if left is None else max(30.0, min(_JOB_WAIT_S, left - 120.0))
    deadline = time.monotonic() + cap
    while True:
        job = ch.get_medical_coding_job(domainId=domain_id, jobId=job_id)
        if job["jobStatus"] in ("SUCCEEDED", "FAILED"):
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"job is still {job['jobStatus']!r} after {cap:.0f}s")
        time.sleep(2.0)


def _results(s3, bucket: str, key: str) -> list:
    body = json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
    return body.get("medicalCodes")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartMedicalCodingJob naming an output bucket that does not exist is refused with
    ValidationException; once that bucket is created the identical request runs and writes
    its results file into it.

    Reference: https://docs.aws.amazon.com/connecthealth/latest/userguide/mc-inputs.html
    """
    ch = ctx.client("connecthealth")
    s3 = ctx.client("s3")

    present = ctx.unique_name("sim2real-xsvc-mchere-").lower()
    _make_bucket(ctx, s3, present)
    ctx.on_cleanup(_teardown(lambda b=present: _purge_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=present, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    domain_id = ch.create_domain(
        name=ctx.unique_name("sim2real-xsvc-mcabs-"), tags={"sim2real": CHECK}
    )["domainId"]
    ctx.on_cleanup(_teardown(lambda d=domain_id: ch.delete_domain(domainId=d),
                             "ResourceNotFoundException"))
    assert _DOMAIN_ID.fullmatch(domain_id), f"domainId of length {len(domain_id)} is off its form"

    def start(bucket: str, token: str) -> dict:
        return ch.start_medical_coding_job(
            domainId=domain_id,
            text=_NOTE,
            encounterContext={"encounterType": "IN_PERSON", "afterHours": False},
            outputDataConfig={"s3OutputPath": f"s3://{bucket}/codes/"},
            clientToken=token,
        )

    # Positive control: the same request against a bucket that exists.
    control = start(present, ctx.unique_name("here-"))
    control_id = _started_job_id(ctx, domain_id, control)
    control_job = _settled_job(ctx, ch, domain_id, control_id)
    assert control_job["jobStatus"] == "SUCCEEDED", (
        f"control job ended {control_job['jobStatus']!r}: {control_job.get('statusDetails')!r}"
    )
    codes = _results(s3, present, f"codes/{control_id}/medical-codes.json")
    assert isinstance(codes, list) and codes, f"control results carry medicalCodes {codes!r}"

    # The one break: the output bucket has never been created.
    absent = ctx.unique_name("sim2real-xsvc-mcgone-").lower()
    ctx.on_cleanup(_teardown(lambda b=absent: _purge_bucket(s3, b), "NoSuchBucket"))
    token = ctx.unique_name("gone-")
    refused = _error(lambda: start(absent, token))
    assert refused == ("ValidationException", "S3 resource not found."), f"refusal was {refused!r}"
    probe = _error(lambda: s3.head_bucket(Bucket=absent))
    assert probe[0] == "404", f"the absent bucket answered HeadBucket with {probe!r}"

    # Restore: create the bucket; the identical request now runs and writes into it.
    _make_bucket(ctx, s3, absent)
    s3.put_bucket_tagging(Bucket=absent, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    restored = start(absent, token)
    restored_id = _started_job_id(ctx, domain_id, restored)
    assert restored_id != control_id, "the re-sent request reused the control job's id"
    restored_job = _settled_job(ctx, ch, domain_id, restored_id)
    assert restored_job["jobStatus"] == "SUCCEEDED", (
        f"job after the bucket was created ended {restored_job['jobStatus']!r}: "
        f"{restored_job.get('statusDetails')!r}"
    )
    want_uri = f"s3://{absent}/codes/{restored_id}/medical-codes.json"
    got_uri = restored_job["medicalCodingOutput"]["uri"]
    assert got_uri == want_uri, f"results uri {got_uri!r} != {want_uri!r}"
    codes = _results(s3, absent, f"codes/{restored_id}/medical-codes.json")
    assert isinstance(codes, list) and codes, f"results carry medicalCodes {codes!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
