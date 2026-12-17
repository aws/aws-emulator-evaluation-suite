"""stop-model-invocation-job-bare-job-id-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-model-invocation-job-bare-job-id-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

_DONE = ("Completed", "PartiallyCompleted", "Failed", "Stopped", "Expired")
_RUNNING = ("Submitted", "Validating", "Scheduled", "InProgress")
# A text-embedding model that serves batch inference in the Region itself, no profile needed.
_BATCH_MODEL = "amazon.titan-embed-text-v2:0"
# Twelve characters of the job-id alphabet that no create returns: a job id this check never made.
_NEVER_CREATED = "zz0000000000"


def _wait(read, done, budget_s: float, what: str):
    """Read until ``done`` holds; raise with the last read when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last {value!r}")
        time.sleep(2.0)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _io_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-batchstop-").lower()
    extra = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **extra)

    def _remove() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_remove)
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _service_role(ctx, bucket: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-batchstop-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=role, PolicyName="batch-io", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role, PolicyName="batch-io"))
    return arn


def _halt(bedrock, job_arn: str, budget_s: float) -> None:
    """Stop the job if it has not ended and wait until it is terminal, so its role and bucket
    are deleted only once nothing uses them."""
    status = bedrock.get_model_invocation_job(jobIdentifier=job_arn)["status"]
    if status in _DONE:
        return
    if status != "Stopping":
        bedrock.stop_model_invocation_job(jobIdentifier=job_arn)
    _wait(lambda: bedrock.get_model_invocation_job(jobIdentifier=job_arn)["status"],
          lambda s: s in _DONE, budget_s, "a terminal batch job")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StopModelInvocationJob refuses the real job's bare 12-character id as an invalid ARN and an
    unknown job ARN as not found, leaving the job running; only the job's own ARN stops it.
    """
    bedrock = ctx.client("bedrock")
    s3 = ctx.client("s3")
    bucket = _io_bucket(ctx)
    role_arn = _service_role(ctx, bucket)
    # A batch job takes at least 100 records.
    records = [json.dumps({"recordId": f"R{n:05d}",
                           "modelInput": {"inputText": f"Colour sample number {n}."}})
               for n in range(100)]
    s3.put_object(Bucket=bucket, Key="input/records.jsonl", Body="\n".join(records).encode())

    def create():
        return bedrock.create_model_invocation_job(
            jobName=ctx.unique_name("sim2real-batchstop-"),
            roleArn=role_arn,
            modelId=_BATCH_MODEL,
            inputDataConfig={"s3InputDataConfig": {"s3Uri": f"s3://{bucket}/input/records.jsonl"}},
            outputDataConfig={"s3OutputDataConfig": {"s3Uri": f"s3://{bucket}/output/"}},
            tags=[{"key": "sim2real", "value": CHECK}],
        )["jobArn"]

    # A role created moments ago may not be assumable yet: bounded retry on its first use.
    job_arn = None
    for attempt in range(8):
        try:
            job_arn = create()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2.0 * (attempt + 1))
    ctx.on_cleanup(lambda arn=job_arn: _halt(bedrock, arn, 45.0))
    try:
        _grade(ctx, bedrock, job_arn)
    finally:
        # The job reads the bucket and acts as the role: it ends before either is deleted.
        _halt(bedrock, job_arn, 900.0)


def _grade(ctx, bedrock, job_arn: str) -> None:
    prefix = f"arn:aws:bedrock:{ctx.region}:{ctx.account}:model-invocation-job/"
    assert re.fullmatch(re.escape(prefix) + r"[a-z0-9]{12}", job_arn), (
        f"jobArn has the form {job_arn.replace(ctx.account, '<account>')!r}, expected the "
        "caller's model-invocation-job ARN ending in a 12-character id"
    )
    unknown_arn = f"{prefix}{_NEVER_CREATED}"
    job_id = job_arn[len(prefix):]
    unknown = _refusal(lambda: bedrock.stop_model_invocation_job(jobIdentifier=unknown_arn))
    assert unknown == ("ResourceNotFoundException",
                       "The provided batch inference job was not found."), (
        f"stopping a job ARN that names no job answered {unknown!r}"
    )
    bare = _refusal(lambda: bedrock.stop_model_invocation_job(jobIdentifier=job_id))
    assert bare == ("ValidationException", "The provided ARN is invalid."), (
        f"stopping the real job by its bare id answered {bare!r}"
    )
    status = bedrock.get_model_invocation_job(jobIdentifier=job_arn)["status"]
    assert status in _RUNNING, (
        f"the real job is {status!r} after two refused stops, expected one of {_RUNNING!r}"
    )

    bedrock.stop_model_invocation_job(jobIdentifier=job_arn)
    final = _wait(lambda: bedrock.get_model_invocation_job(jobIdentifier=job_arn)["status"],
                  lambda s: s in _DONE, 900.0, "a terminal state after the stop")
    assert final == "Stopped", f"the job stopped by its ARN ended {final!r}, not Stopped"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
