"""snomedct-job-stop-after-terminal-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snomedct-job-stop-after-terminal-rejected"
GROUP = "state"
SERVICES = ["comprehendmedical"]

_NOTE = "Patient with chronic sinusitis was started on amoxicillin and reports no allergies."
_TERMINAL = {"COMPLETED", "PARTIAL_SUCCESS", "FAILED", "STOPPED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _job_status(cm, job_id: str) -> str:
    props = cm.describe_snomedct_inference_job(JobId=job_id)["ComprehendMedicalAsyncJobProperties"]
    return props["JobStatus"]


def _wait_terminal(ctx, cm, job_id: str, budget_s: float) -> str:
    """Poll the job until it reports a terminal status; raise when the budget runs out."""
    deadline = time.monotonic() + min(budget_s, max(ctx.time_left() - 30, 10))
    status = _job_status(cm, job_id)
    while status not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {status!r} when the wait for a terminal status ended")
        time.sleep(2)
        status = _job_status(cm, job_id)
    return status


def _settle_job(ctx, cm, job_id: str) -> None:
    """Stop the job if it is still running and wait until it is terminal, before its role goes."""
    if _job_status(cm, job_id) not in _TERMINAL:
        cm.stop_snomedct_inference_job(JobId=job_id)
    _wait_terminal(ctx, cm, job_id, 600)


def _start_job(cm, **request) -> str:
    """Start the job, retrying only while the new role's trust has not yet propagated."""
    delay = 2.0
    for attempt in range(10):
        try:
            return cm.start_snomedct_inference_job(**request)["JobId"]
        except ClientError as exc:
            err = exc.response["Error"]
            untrusted = err["Code"] == "InvalidRequestException" and "trust" in err.get("Message", "")
            if not untrusted or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A running InferSNOMEDCT batch job stops on request and settles in STOPPED; stopping it once
    it is terminal is refused with InvalidRequestException and leaves the job STOPPED."""
    cm = ctx.client("comprehendmedical")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cmsct-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket_then_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="notes/visit.txt", Body=_NOTE.encode("utf-8"))

    role = ctx.unique_name("sim2real-cmsct-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "comprehendmedical.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="notes-bucket", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="notes-bucket"), "NoSuchEntity",
    ))

    job_name = ctx.unique_name("sim2real-cmsct-")
    job_id = _start_job(
        cm,
        JobName=job_name,
        InputDataConfig={"S3Bucket": bucket, "S3Key": "notes/"},
        OutputDataConfig={"S3Bucket": bucket, "S3Key": "results/"},
        DataAccessRoleArn=role_arn,
        LanguageCode="en",
    )
    ctx.on_cleanup(lambda j=job_id: _settle_job(ctx, cm, j))

    # Positive control: the same Stop on the job while it is still running is accepted.
    stopped = cm.stop_snomedct_inference_job(JobId=job_id)
    assert stopped["JobId"] == job_id, f"Stop answered JobId {stopped.get('JobId')!r}, not the job it stopped"

    status = _wait_terminal(ctx, cm, job_id, 900)
    assert status == "STOPPED", f"a job stopped while running settled in {status!r}, expected 'STOPPED'"

    code, message = _refusal(lambda: cm.stop_snomedct_inference_job(JobId=job_id))
    assert (code, message) == ("InvalidRequestException", "Job is already in terminal state."), (
        f"stopping a STOPPED job answered {(code, message)!r}"
    )

    after = _job_status(cm, job_id)
    assert after == "STOPPED", f"the refused Stop moved the job to {after!r}"

    listed = cm.list_snomedct_inference_jobs(Filter={"JobName": job_name})
    rows = [p for p in listed["ComprehendMedicalAsyncJobPropertiesList"] if p["JobId"] == job_id]
    assert len(rows) == 1, f"listing by job name found {len(rows)} rows for the stopped job"
    assert rows[0]["JobStatus"] == "STOPPED", f"the listing reports the job as {rows[0]['JobStatus']!r}"
    assert rows[0]["JobName"] == job_name, "the listed job carries a different JobName than it was started with"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
