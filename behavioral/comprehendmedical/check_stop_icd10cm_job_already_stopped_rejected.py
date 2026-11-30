"""stop-icd10cm-job-already-stopped-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-icd10cm-job-already-stopped-rejected"
GROUP = "async-jobs"
SERVICES = ["comprehendmedical", "iam", "s3"]

_NOTE = "Patient has type 2 diabetes mellitus and essential hypertension.\n"
_TERMINAL = {"COMPLETED", "PARTIAL_SUCCESS", "FAILED", "STOPPED"}
_JOB_WAIT_S = 900.0


def _budget_s(ctx, cap_s: float) -> float:
    """A wait's ceiling: cap_s, bounded by the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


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


def _settle_job(ctx, cm, job_id: str, live: set, cap_s: float = _JOB_WAIT_S) -> str:
    """Stop ``job_id`` unless terminal, then poll Describe until it is; return the final status."""
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    delay = 2.0
    status = ""
    while True:
        resp = cm.describe_icd10_cm_inference_job(JobId=job_id)
        status = resp["ComprehendMedicalAsyncJobProperties"]["JobStatus"]
        if status in _TERMINAL:
            live.discard(job_id)
            return status
        if status in {"SUBMITTED", "IN_PROGRESS"}:
            try:
                cm.stop_icd10_cm_inference_job(JobId=job_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidRequestException":
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"ICD-10-CM job still {status!r} after its wait; left running")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _guarded(live: set, undo):
    """Run ``undo`` only once no job this check started is still live, so none loses its access."""

    def run() -> None:
        if live:
            raise AssertionError(
                f"{len(live)} ICD-10-CM job(s) not terminal; the role and bucket they use were kept"
            )
        undo()

    return run


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


@tags(
    "axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """StopICD10CMInferenceJob stops a running job, and a second stop of the now-STOPPED job is
    refused with InvalidRequestException and leaves it STOPPED.
    """
    cm = ctx.client("comprehendmedical")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    live: set = set()

    bucket = ctx.unique_name("sim2real-behav-cmstop-").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_guarded(live, _teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket")))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="in/note.txt", Body=_NOTE.encode())

    role = ctx.unique_name("sim2real-behav-cmstop-")[:64]
    policy = "job-data"
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "comprehendmedical.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(
        _guarded(live, _teardown(lambda: _delete_role(iam, role, policy), "NoSuchEntity"))
    )
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(access))

    job_id = None
    # A new role's trust reaches the service after a delay it reports as InvalidRequestException.
    for attempt in range(8):
        try:
            job_id = cm.start_icd10_cm_inference_job(
                InputDataConfig={"S3Bucket": bucket, "S3Key": "in/"},
                OutputDataConfig={"S3Bucket": bucket, "S3Key": "out/"},
                DataAccessRoleArn=role_arn, LanguageCode="en",
                JobName=ctx.unique_name("sim2real-behav-cmstop-job-"),
            )["JobId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 30))
    assert job_id, "StartICD10CMInferenceJob returned no JobId"
    live.add(job_id)
    ctx.on_cleanup(lambda jid=job_id: _settle_job(ctx, cm, jid, live))

    first = cm.stop_icd10_cm_inference_job(JobId=job_id)
    assert first["JobId"] == job_id, "the first stop answered for a different job id"
    status = _settle_job(ctx, cm, job_id, live)
    assert status == "STOPPED", f"a job stopped while running ended {status!r}, not STOPPED"

    try:
        again = cm.stop_icd10_cm_inference_job(JobId=job_id)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"a second stop of a STOPPED job was accepted: {sorted(again)!r}")
    want = ("InvalidRequestException", "Job is already in terminal state.")
    assert got == want, f"stopping a STOPPED job was refused with {got!r}"

    resp = cm.describe_icd10_cm_inference_job(JobId=job_id)
    after = resp["ComprehendMedicalAsyncJobProperties"]
    assert after["JobStatus"] == "STOPPED", f"the refused stop moved the job to {after['JobStatus']!r}"
    assert after["JobId"] == job_id, "Describe answered for a different job id"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
