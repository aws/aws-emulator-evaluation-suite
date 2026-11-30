"""start-entities-v2-job-absent-input-folder-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-entities-v2-job-absent-input-folder-rejected"
GROUP = "validation"
SERVICES = ["comprehendmedical"]

_TERMINAL = {"COMPLETED", "PARTIAL_SUCCESS", "FAILED", "STOPPED"}
_JOB_WAIT_BUDGET_S = 900.0
_NOTE = b"Seen today for a sore throat. Started amoxicillin 500 mg three times a day."


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _job_status(cm, job_id: str) -> str:
    props = cm.describe_entities_detection_v2_job(JobId=job_id)
    return props["ComprehendMedicalAsyncJobProperties"]["JobStatus"]


def _wait_terminal(ctx, cm, job_id: str) -> str:
    left = ctx.time_left()
    budget = _JOB_WAIT_BUDGET_S if left is None else min(_JOB_WAIT_BUDGET_S, left - 30)
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        status = _job_status(cm, job_id)
        if status in _TERMINAL or time.monotonic() > deadline:
            return status
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _halt(ctx, cm, job_id: str) -> None:
    """Stop the job unless it already ended, then wait for a terminal status."""
    try:
        cm.stop_entities_detection_v2_job(JobId=job_id)
    except ClientError:
        if _job_status(cm, job_id) not in _TERMINAL:
            raise
    status = _wait_terminal(ctx, cm, job_id)
    if status not in _TERMINAL:
        raise AssertionError(f"job still {status!r} at the end of its wait")


def _jobs_named(cm, name: str) -> list[str]:
    ids, token = [], None
    while True:
        kwargs = {"Filter": {"JobName": name}, "MaxResults": 50}
        if token:
            kwargs["NextToken"] = token
        page = cm.list_entities_detection_v2_jobs(**kwargs)
        ids += [j["JobId"] for j in page["ComprehendMedicalAsyncJobPropertiesList"]
                if j.get("JobName") == name]
        token = page.get("NextToken")
        if not token:
            return ids


def _start(cm, name, bucket, folder, role_arn):
    return cm.start_entities_detection_v2_job(
        JobName=name, LanguageCode="en", DataAccessRoleArn=role_arn,
        InputDataConfig={"S3Bucket": bucket, "S3Key": folder},
        OutputDataConfig={"S3Bucket": bucket, "S3Key": "results/"},
    )["JobId"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartEntitiesDetectionV2Job refuses an input folder holding no objects with
    ResourceNotFoundException and starts no job; once a note lands there the same request starts.

    Reference: https://docs.aws.amazon.com/comprehend-medical/latest/dev/textanalysis-batchapi.html
    """
    cm = ctx.client("comprehendmedical")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cmv2-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="ready/note-1.txt", Body=_NOTE)

    role = ctx.unique_name("sim2real-cmv2-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "comprehendmedical.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="notes", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="notes"),
                             "NoSuchEntity"))

    # Control: a folder holding a note starts a job once the new role can be assumed.
    control_name = ctx.unique_name("sim2real-cmv2-ok-")
    control_id = None
    for attempt in range(8):
        try:
            control_id = _start(cm, control_name, bucket, "ready/", role_arn)
            break
        except ClientError as err:
            if err.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    ctx.on_cleanup(lambda jid=control_id: _halt(ctx, cm, jid))
    assert re.fullmatch(r"[0-9a-f]{32}", control_id), (
        f"the control start returned a JobId of {len(control_id)} characters that is not 32 "
        "lowercase hex digits"
    )

    probe_name = ctx.unique_name("sim2real-cmv2-empty-")
    got = _refusal(lambda: _start(cm, probe_name, bucket, "pending/", role_arn))
    expected = ("ResourceNotFoundException", "The input S3 folder specified does not exist")
    assert got == expected, f"an empty input folder was refused with {got!r}, expected {expected!r}"

    for _ in range(20):
        if control_id in _jobs_named(cm, control_name):
            break
        time.sleep(2)
    else:
        raise AssertionError("the control job never appeared in ListEntitiesDetectionV2Jobs")
    leaked = _jobs_named(cm, probe_name)
    assert leaked == [], f"the refused request still created {len(leaked)} job(s)"

    s3.put_object(Bucket=bucket, Key="pending/note-2.txt", Body=_NOTE)
    retry_id = _start(cm, probe_name, bucket, "pending/", role_arn)
    ctx.on_cleanup(lambda jid=retry_id: _halt(ctx, cm, jid))
    assert re.fullmatch(r"[0-9a-f]{32}", retry_id), (
        f"the start after the note arrived returned a JobId of {len(retry_id)} characters that "
        "is not 32 lowercase hex digits"
    )
    props = cm.describe_entities_detection_v2_job(JobId=retry_id)
    props = props["ComprehendMedicalAsyncJobProperties"]
    seen = (props["JobName"], props["InputDataConfig"]["S3Bucket"],
            props["InputDataConfig"]["S3Key"])
    assert seen == (probe_name, bucket, "pending/"), (
        f"the job started after the note arrived describes as {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
