"""get-model-invocation-job-policy-naming-another-job-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-model-invocation-job-policy-naming-another-job-rejected"
GROUP = "overly-permissive"
SERVICES = ["bedrock", "iam"]

_MODEL_ID = "amazon.titan-embed-text-v2:0"
_RECORDS = 100  # the batch inference minimum record count for a job
_ACTION = "bedrock:GetModelInvocationJob"
_READER_POLICY = "job-read"
_SESSION = "job-reader"
_STATUSES = {
    "Submitted", "InProgress", "Completed", "Failed", "Stopping", "Stopped",
    "PartiallyCompleted", "Expired", "Validating", "Scheduled",
}
_SETTLED = {"Stopped", "Completed", "PartiallyCompleted", "Failed", "Expired"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap_s, left - 30.0))


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _halt_job(ctx, bedrock, job_arn: str) -> None:
    """Stop the job unless it already settled, then wait until it reports a settled status."""
    try:
        bedrock.stop_model_invocation_job(jobIdentifier=job_arn)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ResourceNotFoundException":
            return
        if code != "ValidationException":
            raise
    end = _deadline(ctx, 600.0)
    pause = 2.0
    while True:
        status = bedrock.get_model_invocation_job(jobIdentifier=job_arn)["status"]
        if status in _SETTLED:
            return
        if time.monotonic() > end:
            raise AssertionError(f"batch job still {status!r} at the end of its cleanup wait")
        time.sleep(pause)
        pause = min(pause * 2, 16.0)


def _service_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-mijsvc-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/in/*"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/out/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="batch-io", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="batch-io"),
            "NoSuchEntity",
        )
    )
    return arn


def _start_job(ctx, bedrock, role_arn: str, bucket: str, job_name: str) -> dict:
    """CreateModelInvocationJob, retried only while Bedrock cannot yet assume the new role."""
    pause = 2.0
    for attempt in range(10):
        try:
            return bedrock.create_model_invocation_job(
                jobName=job_name,
                roleArn=role_arn,
                modelId=_MODEL_ID,
                inputDataConfig={"s3InputDataConfig": {"s3Uri": f"s3://{bucket}/in/records.jsonl"}},
                outputDataConfig={"s3OutputDataConfig": {"s3Uri": f"s3://{bucket}/out/"}},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        except ClientError as exc:
            err = exc.response["Error"]
            role_pending = err["Code"] == "ValidationException" and "role" in err.get("Message", "").lower()
            if not role_pending or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _reader_session(ctx, role_arn: str):
    sts = ctx.client("sts")
    pause = 1.0
    for attempt in range(10):
        try:
            out = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    creds = out["Credentials"]
    client = ctx.client(
        "bedrock",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )
    return client, out["AssumedRoleUser"]["Arn"]


def _read_once_allowed(ctx, reader, job_arn: str) -> dict:
    end = _deadline(ctx, 120.0)
    pause = 1.0
    while True:
        try:
            return reader.get_model_invocation_job(jobIdentifier=job_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or time.monotonic() > end:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _refusal_once_narrowed(ctx, reader, job_arn: str) -> tuple:
    end = _deadline(ctx, 180.0)
    pause = 1.0
    while True:
        try:
            reader.get_model_invocation_job(jobIdentifier=job_arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > end:
            raise AssertionError("the job stayed readable after the policy moved to another job")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _job_policy(resource: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": _ACTION, "Resource": resource}],
        }
    )


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetModelInvocationJob returns a job's status to a role allowed on that job's ARN, refuses it
    with AccessDeniedException once the policy names another job's ARN, and serves it again after
    the policy is restored, through to the Stopped status after StopModelInvocationJob.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/batch-inference-permissions.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bedrock = ctx.client("bedrock")

    bucket = ctx.unique_name("sim2real-xsvc-mij-").lower()
    if ctx.region == "us-east-1":  # CreateBucket refuses a us-east-1 LocationConstraint
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    lines = (
        json.dumps({"recordId": f"R{i:05d}", "modelInput": {"inputText": f"entry number {i}"}})
        for i in range(_RECORDS)
    )
    s3.put_object(Bucket=bucket, Key="in/records.jsonl", Body="\n".join(lines).encode())

    service_role_arn = _service_role(ctx, iam, bucket)
    job_name = ctx.unique_name("sim2real-xsvc-mij-")
    job_arn = _start_job(ctx, bedrock, service_role_arn, bucket, job_name)["jobArn"]
    ctx.on_cleanup(lambda a=job_arn: _halt_job(ctx, bedrock, a))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:bedrock:{re.escape(ctx.region)}:{ctx.account}:model-invocation-job/[a-z0-9]{{12}}",
        job_arn,
    ), "CreateModelInvocationJob returned a jobArn without the model-invocation-job ARN shape"
    job_id = job_arn.rsplit("/", 1)[1]
    other_arn = job_arn[: -len(job_id)] + ("0" * 12 if job_id != "0" * 12 else "1" * 12)

    reader_name = ctx.unique_name("sim2real-xsvc-mijrd-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    reader_role = iam.create_role(
        RoleName=reader_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda n=reader_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=reader_name, PolicyName=_READER_POLICY, PolicyDocument=_job_policy(job_arn))
    ctx.on_cleanup(
        _teardown(
            lambda n=reader_name: iam.delete_role_policy(RoleName=n, PolicyName=_READER_POLICY),
            "NoSuchEntity",
        )
    )
    reader, session_arn = _reader_session(ctx, reader_role["Arn"])
    assert session_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{reader_name}/{_SESSION}", (
        "the assumed session ARN does not name the reader role and session"
    )

    seen = _read_once_allowed(ctx, reader, job_arn)
    assert (seen["jobArn"], seen["jobName"], seen["roleArn"]) == (job_arn, job_name, service_role_arn), (
        "GetModelInvocationJob through the allowed role did not describe the job the check created"
    )
    assert seen["status"] in _STATUSES, f"status {seen['status']!r} is not a ModelInvocationJobStatus"

    iam.put_role_policy(RoleName=reader_name, PolicyName=_READER_POLICY, PolicyDocument=_job_policy(other_arn))
    code, message = _refusal_once_narrowed(ctx, reader, job_arn)
    assert (code, message) == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: {_ACTION} on resource: {job_arn} "
        f"because no identity-based policy allows the {_ACTION} action",
    ), f"the reader allowed only on another job got {code!r}: {message!r}"

    iam.put_role_policy(RoleName=reader_name, PolicyName=_READER_POLICY, PolicyDocument=_job_policy(job_arn))
    _read_once_allowed(ctx, reader, job_arn)

    bedrock.stop_model_invocation_job(jobIdentifier=job_arn)
    end = _deadline(ctx, 600.0)
    pause = 2.0
    while True:
        final = _read_once_allowed(ctx, reader, job_arn)
        if final["status"] in _SETTLED or time.monotonic() > end:
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    assert final["status"] == "Stopped", (
        f"after StopModelInvocationJob the allowed reader saw status {final['status']!r}, not 'Stopped'"
    )
    assert final["jobArn"] == job_arn, "the final read described a different job"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
