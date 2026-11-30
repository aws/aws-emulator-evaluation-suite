"""start-icd10cm-job-empty-input-prefix-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-icd10cm-job-empty-input-prefix-rejected"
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


def _job_names(cm, name: str) -> list:
    """The names of the ICD-10-CM jobs ListICD10CMInferenceJobs returns under the name filter."""
    names, token = [], None
    while True:
        kwargs = {"Filter": {"JobName": name}, "MaxResults": 10}
        if token:
            kwargs["NextToken"] = token
        page = cm.list_icd10_cm_inference_jobs(**kwargs)
        names += [j.get("JobName") for j in page["ComprehendMedicalAsyncJobPropertiesList"]]
        token = page.get("NextToken")
        if not token:
            return names


@tags(
    "axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """StartICD10CMInferenceJob refuses an input prefix holding no documents with
    ResourceNotFoundException and starts no job, while the same request naming the populated
    prefix starts one.
    """
    cm = ctx.client("comprehendmedical")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    live: set = set()

    bucket = ctx.unique_name("sim2real-behav-cmicd-").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_guarded(live, _teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket")))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="notes/visit.txt", Body=_NOTE.encode())

    role = ctx.unique_name("sim2real-behav-cmicd-")[:64]
    policy = "s3-access"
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
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(access))

    def start(prefix: str, job_name: str) -> str:
        job_id = cm.start_icd10_cm_inference_job(
            InputDataConfig={"S3Bucket": bucket, "S3Key": prefix},
            OutputDataConfig={"S3Bucket": bucket, "S3Key": "results/"},
            DataAccessRoleArn=role_arn, LanguageCode="en", JobName=job_name,
        )["JobId"]
        live.add(job_id)
        ctx.on_cleanup(lambda jid=job_id: _settle_job(ctx, cm, jid, live))
        return job_id

    # Positive control first: it also waits out IAM propagation of the new role's trust, which
    # the service reports as InvalidRequestException until the role becomes assumable.
    control_name = ctx.unique_name("sim2real-behav-cmicd-ok-")
    control_id = None
    for attempt in range(8):
        try:
            control_id = start("notes/", control_name)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 30))
    assert control_id, "the populated input prefix did not start a job"

    refused_name = ctx.unique_name("sim2real-behav-cmicd-no-")
    try:
        accepted = start("absent/", refused_name)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(
            f"an input prefix with no documents started a job (id length {len(accepted)})"
        )
    want = ("ResourceNotFoundException", "The input S3 folder specified does not exist")
    assert got == want, f"empty input prefix refused with {got!r}"

    assert _job_names(cm, refused_name) == [], (
        f"the refused request left jobs named after it: {_job_names(cm, refused_name)!r}"
    )
    assert _job_names(cm, control_name) == [control_name], (
        f"the control job is not listed under its name: {_job_names(cm, control_name)!r}"
    )
    final = _settle_job(ctx, cm, control_id, live)
    assert final in _TERMINAL, f"the control job ended in {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
