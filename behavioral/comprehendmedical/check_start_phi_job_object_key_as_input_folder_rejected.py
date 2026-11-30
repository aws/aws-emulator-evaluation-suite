"""start-phi-job-object-key-as-input-folder-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-phi-job-object-key-as-input-folder-rejected"
GROUP = "validation"
SERVICES = ["comprehendmedical"]

_ENDED = {"COMPLETED", "PARTIAL_SUCCESS", "FAILED", "STOPPED"}
_STOP_WAIT_BUDGET_S = 900.0
_VISIT = b"Jane Roe, age 42, visited the clinic on 2024-03-05 with a mild headache."


def _refused(call):
    """The (code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {reply!r}")


def _undo(fn, *missing: str):
    def wrapped() -> None:
        try:
            fn()
        except ClientError as err:
            if err.response["Error"]["Code"] not in missing:
                raise

    return wrapped


def _empty_bucket_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _phi_status(cm, job_id: str) -> str:
    return cm.describe_phi_detection_job(JobId=job_id)[
        "ComprehendMedicalAsyncJobProperties"]["JobStatus"]


def _stop_and_settle(ctx, cm, job_id: str) -> None:
    """Stop a job that has not ended and wait until it reports an ended status."""
    try:
        cm.stop_phi_detection_job(JobId=job_id)
    except ClientError:
        if _phi_status(cm, job_id) not in _ENDED:
            raise
    left = ctx.time_left()
    budget = _STOP_WAIT_BUDGET_S if left is None else min(_STOP_WAIT_BUDGET_S, left - 30)
    deadline = time.monotonic() + budget
    status = _phi_status(cm, job_id)
    pause = 2.0
    while status not in _ENDED:
        if time.monotonic() > deadline:
            raise AssertionError(f"PHI job still {status!r} when its stop wait ran out")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
        status = _phi_status(cm, job_id)


def _phi_jobs_called(cm, name: str) -> list[str]:
    found, token = [], None
    while True:
        args = {"Filter": {"JobName": name}, "MaxResults": 50}
        if token:
            args["NextToken"] = token
        page = cm.list_phi_detection_jobs(**args)
        found += [p["JobId"] for p in page["ComprehendMedicalAsyncJobPropertiesList"]
                  if p.get("JobName") == name]
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartPHIDetectionJob reads S3Key as a folder: the key of an existing note is refused with
    ResourceNotFoundException and starts no job, while the folder that holds the note starts one.

    Reference: https://docs.aws.amazon.com/comprehend-medical/latest/api/API_InputDataConfig.html
    """
    cm = ctx.client("comprehendmedical")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cmphi-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda: _empty_bucket_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    note_key = "visits/2024/visit.txt"
    s3.put_object(Bucket=bucket, Key=note_key, Body=_VISIT)
    head = s3.head_object(Bucket=bucket, Key=note_key)
    assert head["ContentLength"] == len(_VISIT), f"stored note is {head['ContentLength']} bytes"

    role = ctx.unique_name("sim2real-cmphi-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"Service": "comprehendmedical.amazonaws.com"},
        }]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="phi-io", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
        ]}))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="phi-io"),
                         "NoSuchEntity"))

    def start(name: str, key: str) -> str:
        return cm.start_phi_detection_job(
            JobName=name, LanguageCode="en", DataAccessRoleArn=role_arn,
            InputDataConfig={"S3Bucket": bucket, "S3Key": key},
            OutputDataConfig={"S3Bucket": bucket, "S3Key": "phi-out/"},
        )["JobId"]

    folder_name = ctx.unique_name("sim2real-cmphi-dir-")
    folder_job = None
    for attempt in range(8):
        try:
            folder_job = start(folder_name, "visits/2024/")
            break
        except ClientError as err:
            # A new role is refused as unusable until IAM has propagated it.
            if err.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    ctx.on_cleanup(lambda jid=folder_job: _stop_and_settle(ctx, cm, jid))
    assert re.fullmatch(r"[0-9a-f]{32}", folder_job), (
        f"the folder start returned a JobId of {len(folder_job)} characters that is not 32 "
        "lowercase hex digits"
    )

    key_name = ctx.unique_name("sim2real-cmphi-key-")
    got = _refused(lambda: start(key_name, note_key))
    want = ("ResourceNotFoundException", "The input S3 folder specified does not exist")
    assert got == want, f"an object key as S3Key was refused with {got!r}, expected {want!r}"

    for _ in range(20):
        if folder_job in _phi_jobs_called(cm, folder_name):
            break
        time.sleep(2)
    else:
        raise AssertionError("the job started on the folder never appeared in ListPHIDetectionJobs")
    stray = _phi_jobs_called(cm, key_name)
    assert stray == [], f"the refused start still left {len(stray)} job(s) under its name"

    props = cm.describe_phi_detection_job(JobId=folder_job)["ComprehendMedicalAsyncJobProperties"]
    assert props["InputDataConfig"]["S3Key"] == "visits/2024/", (
        f"the folder job describes its input as {props['InputDataConfig']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
