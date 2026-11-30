"""stop-rxnorm-job-after-stopped-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-rxnorm-job-after-stopped-rejected"
GROUP = "state"
SERVICES = ["comprehendmedical"]

_DOCUMENT = "Started amoxicillin 500 mg by mouth three times a day for ten days for otitis media."
_ACTIVE = {"SUBMITTED", "IN_PROGRESS", "STOP_REQUESTED"}
_HALT_WAIT_S = 600.0
_NOT_TRUSTED_YET = "The provided IAM role does not trust Comprehend Medical service principle."


def _error_of(call):
    """(code, message) of the refusal ``call`` raises; an accepted call raises AssertionError."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {reply!r}")


def _undo_unless_gone(undo, *gone):
    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return runner


def _job(cm, job_id: str) -> dict:
    return cm.describe_rx_norm_inference_job(JobId=job_id)["ComprehendMedicalAsyncJobProperties"]


def _await_halt(ctx, cm, job_id: str) -> dict:
    """Read the job until no running state remains, backing off; raise when the wait is spent."""
    limit = time.monotonic() + min(_HALT_WAIT_S, max(10.0, (ctx.time_left() or _HALT_WAIT_S) - 20.0))
    props, nap = _job(cm, job_id), 2.0
    while props["JobStatus"] in _ACTIVE:
        if time.monotonic() > limit:
            raise AssertionError(f"job remained {props['JobStatus']!r} past its wait")
        time.sleep(nap)
        nap = min(nap * 1.5, 20.0)
        props = _job(cm, job_id)
    return props


def _halt_for_cleanup(ctx, cm, job_id: str) -> None:
    if _job(cm, job_id)["JobStatus"] in {"SUBMITTED", "IN_PROGRESS"}:
        cm.stop_rx_norm_inference_job(JobId=job_id)
    _await_halt(ctx, cm, job_id)


def _no_job_running(cm, job_ids: list) -> None:
    """A role or bucket is removed only after every job reading it has halted."""
    busy = [jid for jid in job_ids if _job(cm, jid)["JobStatus"] in _ACTIVE]
    if busy:
        raise AssertionError(f"{len(busy)} job(s) still running; keeping their role and bucket")


def _drop_bucket(cm, s3, bucket: str, job_ids: list) -> None:
    _no_job_running(cm, job_ids)
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(cm, iam, role: str, job_ids: list) -> None:
    _no_job_running(cm, job_ids)
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _launch(cm, **request) -> str:
    """Start the job, retrying only while IAM has not yet propagated the new role's trust."""
    for attempt in range(8):
        try:
            return cm.start_rx_norm_inference_job(**request)["JobId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidRequestException" or not err.get("Message", "").startswith(_NOT_TRUSTED_YET):
                raise
            time.sleep(min(30, 3 * 2 ** attempt))
    raise AssertionError("the service never accepted the data access role's trust policy")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StopRxNormInferenceJob halts a running RxNorm job to STOPPED, and a second stop of that
    now-terminal job is refused with InvalidRequestException and leaves the job's record unchanged.
    """
    cm = ctx.client("comprehendmedical")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = ctx.unique_name("sim2real-behav-cmstop-")
    role = ctx.unique_name("sim2real-behav-cmstop-role-")
    job_ids: list = []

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
    ctx.on_cleanup(_undo_unless_gone(lambda: _drop_role(cm, iam, role, job_ids), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="job-data", PolicyDocument=json.dumps(grants))

    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_undo_unless_gone(lambda: _drop_bucket(cm, s3, bucket, job_ids), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="in/rx.txt", Body=_DOCUMENT.encode())

    job_id = _launch(
        cm, InputDataConfig={"S3Bucket": bucket, "S3Key": "in/"},
        OutputDataConfig={"S3Bucket": bucket, "S3Key": "out/"},
        DataAccessRoleArn=role_arn, LanguageCode="en",
        JobName=ctx.unique_name("sim2real-behav-cmstop-job-"),
    )
    ctx.on_cleanup(lambda jid=job_id: _halt_for_cleanup(ctx, cm, jid))
    job_ids.append(job_id)

    first = cm.stop_rx_norm_inference_job(JobId=job_id)
    assert first["JobId"] == job_id, f"the accepted stop answered for job {first.get('JobId')!r}"
    halted = _await_halt(ctx, cm, job_id)
    assert halted["JobStatus"] == "STOPPED", f"a stopped job ended {halted['JobStatus']!r}"

    code, message = _error_of(lambda: cm.stop_rx_norm_inference_job(JobId=job_id))
    assert code == "InvalidRequestException", f"stopping a STOPPED job gave {code!r} ({message!r})"
    assert message == "Job is already in terminal state.", f"unexpected refusal message {message!r}"

    after = _job(cm, job_id)
    assert after["JobStatus"] == "STOPPED", f"the refused stop moved the job to {after['JobStatus']!r}"
    assert after.get("EndTime") == halted.get("EndTime"), (
        f"the refused stop changed EndTime from {halted.get('EndTime')!r} to {after.get('EndTime')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
