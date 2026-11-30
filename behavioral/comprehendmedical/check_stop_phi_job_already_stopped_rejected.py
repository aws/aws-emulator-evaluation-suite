"""stop-phi-job-already-stopped-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "stop-phi-job-already-stopped-rejected"
GROUP = "state"
SERVICES = ["comprehendmedical"]

_FINAL = {"COMPLETED", "PARTIAL_SUCCESS", "FAILED", "STOPPED"}
_FINISH_WAIT_BUDGET_S = 900.0
_CHART = b"Follow-up for John Doe on 2024-06-11. Blood pressure is well controlled."


def _code_and_message(call):
    """What ``call`` is refused with, as (code, message); success raises instead."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the call should have been refused; it answered {out!r}")


def _safe(fn, *absent: str):
    def go() -> None:
        try:
            fn()
        except ClientError as err:
            if err.response["Error"]["Code"] not in absent:
                raise

    return go


def _clear_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _props(cm, job_id: str) -> dict:
    return cm.describe_phi_detection_job(JobId=job_id)["ComprehendMedicalAsyncJobProperties"]


def _until_final(ctx, cm, job_id: str) -> dict:
    left = ctx.time_left()
    budget = _FINISH_WAIT_BUDGET_S if left is None else min(_FINISH_WAIT_BUDGET_S, left - 30)
    deadline = time.monotonic() + budget
    props = _props(cm, job_id)
    pause = 2.0
    while props["JobStatus"] not in _FINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {props['JobStatus']!r} after {budget:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
        props = _props(cm, job_id)
    return props


def _final_before_delete(ctx, cm, job_id: str) -> None:
    """Make sure the job has ended before the bucket and role it reads are removed."""
    if _props(cm, job_id)["JobStatus"] not in _FINAL:
        try:
            cm.stop_phi_detection_job(JobId=job_id)
        except ClientError:
            if _props(cm, job_id)["JobStatus"] not in _FINAL:
                raise
        _until_final(ctx, cm, job_id)


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StopPHIDetectionJob stops a running job, which then reports STOPPED; a second stop of the
    stopped job is refused with InvalidRequestException and leaves its status and end time as is.

    Reference: https://docs.aws.amazon.com/comprehend-medical/latest/api/API_StopPHIDetectionJob.html
    """
    cm = ctx.client("comprehendmedical")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cmstop-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_safe(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="charts/chart.txt", Body=_CHART)

    role = ctx.unique_name("sim2real-cmstop-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "comprehendmedical.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_safe(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="charts", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        ]}))
    ctx.on_cleanup(_safe(lambda: iam.delete_role_policy(RoleName=role, PolicyName="charts"),
                         "NoSuchEntity"))

    job_name = ctx.unique_name("sim2real-cmstop-")
    job_id = None
    for attempt in range(8):
        try:
            job_id = cm.start_phi_detection_job(
                JobName=job_name, LanguageCode="en", DataAccessRoleArn=role_arn,
                InputDataConfig={"S3Bucket": bucket, "S3Key": "charts/"},
                OutputDataConfig={"S3Bucket": bucket, "S3Key": "redacted/"},
            )["JobId"]
            break
        except ClientError as err:
            # A role created moments ago is refused until IAM propagation completes.
            if err.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    ctx.on_cleanup(lambda jid=job_id: _final_before_delete(ctx, cm, jid))
    assert re.fullmatch(r"[0-9a-f]{32}", job_id), (
        f"StartPHIDetectionJob returned a JobId of {len(job_id)} characters that is not 32 "
        "lowercase hex digits"
    )

    first = cm.stop_phi_detection_job(JobId=job_id)
    assert first["JobId"] == job_id, "the first stop answered for a different job id"

    stopped = _until_final(ctx, cm, job_id)
    assert stopped["JobStatus"] == "STOPPED", (
        f"a job stopped right after its start ended as {stopped['JobStatus']!r}, not STOPPED"
    )
    assert stopped["JobName"] == job_name, "the stopped job describes under another name"

    got = _code_and_message(lambda: cm.stop_phi_detection_job(JobId=job_id))
    want = ("InvalidRequestException", "Job is already in terminal state.")
    assert got == want, f"stopping a STOPPED job was refused with {got!r}, expected {want!r}"

    assert "EndTime" in stopped, "the STOPPED job describes without an EndTime"
    after = _props(cm, job_id)
    assert "EndTime" in after, "after the refused stop the job describes without an EndTime"
    assert (after["JobStatus"], after["EndTime"]) == ("STOPPED", stopped["EndTime"]), (
        f"the refused stop moved the job to {after['JobStatus']!r}, "
        f"end time {after['EndTime']!r} (was {stopped['EndTime']!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
