"""start-snomedct-job-missing-input-folder-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-snomedct-job-missing-input-folder-rejected"
GROUP = "validation"
SERVICES = ["comprehendmedical"]

_NOTE = "History of type 2 diabetes mellitus; presents today with acute bronchitis and wheezing."
_RUNNING = {"SUBMITTED", "IN_PROGRESS", "STOP_REQUESTED"}
_STOP_WAIT_S = 600.0
_UNTRUSTED = "The provided IAM role does not trust Comprehend Medical service principle."


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _teardown(undo, *gone_codes):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(cm, s3, bucket: str, jobs: list) -> None:
    _require_settled(cm, jobs)
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _delete_role(cm, iam, role: str, jobs: list) -> None:
    _require_settled(cm, jobs)
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _status(cm, job_id: str) -> str:
    return cm.describe_snomedct_inference_job(JobId=job_id)["ComprehendMedicalAsyncJobProperties"]["JobStatus"]


def _wait_until_terminal(ctx, cm, job_id: str, wait_s: float) -> str:
    """Poll the job until it leaves every running state; raise if it is still running after wait_s."""
    deadline = time.monotonic() + min(wait_s, max(10.0, (ctx.time_left() or wait_s) - 20.0))
    status, pause = _status(cm, job_id), 2.0
    while status in _RUNNING:
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {status!r} after its wait ran out")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
        status = _status(cm, job_id)
    return status


def _settle_job(ctx, cm, job_id: str) -> None:
    """Stop the job if it still runs, then wait until it is terminal."""
    if _status(cm, job_id) in {"SUBMITTED", "IN_PROGRESS"}:
        cm.stop_snomedct_inference_job(JobId=job_id)
    _wait_until_terminal(ctx, cm, job_id, _STOP_WAIT_S)


def _require_settled(cm, jobs: list) -> None:
    """Refuse to remove the role or bucket while a job that uses them still runs."""
    running = {jid: st for jid in jobs if (st := _status(cm, jid)) in _RUNNING}
    if running:
        raise AssertionError(f"job(s) still running, role and bucket kept: {running!r}")


def _jobs_named(cm, name: str) -> list:
    found, token = [], None
    while True:
        kwargs = {"Filter": {"JobName": name}, "MaxResults": 10}
        if token:
            kwargs["NextToken"] = token
        page = cm.list_snomedct_inference_jobs(**kwargs)
        found.extend(page.get("ComprehendMedicalAsyncJobPropertiesList", []))
        token = page.get("NextToken")
        if not token:
            return found


def _start_once_role_is_trusted(cm, **request) -> str:
    """StartSNOMEDCTInferenceJob, retried only while the new role's trust is still propagating."""
    for attempt in range(8):
        try:
            return cm.start_snomedct_inference_job(**request)["JobId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidRequestException" or not err.get("Message", "").startswith(_UNTRUSTED):
                raise
            time.sleep(min(30, 3 * 2 ** attempt))
    raise AssertionError("the data access role was never accepted as trusting the service")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartSNOMEDCTInferenceJob refuses an input S3 prefix holding no documents with
    ResourceNotFoundException and creates no job, while the same bucket's populated prefix starts one.
    """
    cm = ctx.client("comprehendmedical")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = ctx.unique_name("sim2real-behav-cmsn-")
    role = ctx.unique_name("sim2real-behav-cmsn-role-")
    jobs: list = []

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
    ctx.on_cleanup(_teardown(lambda: _delete_role(cm, iam, role, jobs), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="bucket-access", PolicyDocument=json.dumps(access))

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(cm, s3, bucket, jobs), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="notes/visit.txt", Body=_NOTE.encode())

    control_name = ctx.unique_name("sim2real-behav-cmsn-ok-")
    control_id = _start_once_role_is_trusted(
        cm, InputDataConfig={"S3Bucket": bucket, "S3Key": "notes/"},
        OutputDataConfig={"S3Bucket": bucket, "S3Key": "results/"},
        DataAccessRoleArn=role_arn, LanguageCode="en", JobName=control_name,
    )
    ctx.on_cleanup(lambda jid=control_id: _settle_job(ctx, cm, jid))
    jobs.append(control_id)

    refused_name = ctx.unique_name("sim2real-behav-cmsn-bad-")
    code, message = _refusal(lambda: cm.start_snomedct_inference_job(
        InputDataConfig={"S3Bucket": bucket, "S3Key": "no-such-notes/"},
        OutputDataConfig={"S3Bucket": bucket, "S3Key": "results/"},
        DataAccessRoleArn=role_arn, LanguageCode="en", JobName=refused_name,
    ))
    assert code == "ResourceNotFoundException", f"an empty input prefix gave {code!r} ({message!r})"
    expected = "The input S3 folder specified does not exist"
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    refused_jobs = _jobs_named(cm, refused_name)
    assert refused_jobs == [], f"the refused start still created job(s): {refused_jobs!r}"

    control_jobs = _jobs_named(cm, control_name)
    assert [j["JobId"] for j in control_jobs] == [control_id], (
        f"listing by the accepted job's name returned {[j.get('JobId') for j in control_jobs]!r}"
    )
    props = cm.describe_snomedct_inference_job(JobId=control_id)["ComprehendMedicalAsyncJobProperties"]
    assert props["InputDataConfig"] == {"S3Bucket": bucket, "S3Key": "notes/"}, (
        f"the accepted job reads from {props.get('InputDataConfig')!r}"
    )

    cm.stop_snomedct_inference_job(JobId=control_id)
    final = _wait_until_terminal(ctx, cm, control_id, _STOP_WAIT_S)
    assert final == "STOPPED", f"the accepted job ended {final!r} after a stop, expected 'STOPPED'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
