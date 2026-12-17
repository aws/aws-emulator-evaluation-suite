"""create-model-invocation-job-token-replay-returns-the-first-job."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-model-invocation-job-token-replay-returns-the-first-job"
GROUP = "idempotency"
SERVICES = ["bedrock"]

# Titan Text Embeddings V2 serves batch inference in-Region; its fixed minimum is 100 records.
_MODEL_ID = "amazon.titan-embed-text-v2:0"
_RECORDS = 100
_TAG = [{"key": "sim2real", "value": CHECK}]
_TERMINAL = ("Stopped", "Completed", "PartiallyCompleted", "Failed", "Expired")


def _check_arn(ctx, arn, kind: str) -> None:
    """Assert ``arn`` names a {kind} in the caller's own account and Region."""
    pattern = rf"^arn:aws:bedrock:{re.escape(ctx.region)}:{ctx.account}:{kind}/[a-z0-9]{{12}}$"
    assert isinstance(arn, str) and re.fullmatch(pattern, arn), (
        f"the returned {kind} ARN does not have the {kind} ARN shape for this account and Region"
    )


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-mij-idem-").lower()
    if ctx.region == "us-east-1":
        # CreateBucket refuses a LocationConstraint naming us-east-1.
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _drop() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errs = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errs:
                    raise AssertionError(f"{len(errs)} object(s) were not deleted: {errs[:2]!r}")
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_drop)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _make_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-mij-idem-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow", "Action": ["s3:PutObject"],
             "Resource": [f"arn:aws:s3:::{bucket}/results/*"]},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="batch-io", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="batch-io"))
    return arn


def _submit(make, attempts: int = 8):
    """Run ``make()``, retrying only while the new role's trust is not yet visible to Bedrock."""
    for i in range(attempts):
        try:
            return make()
        except ClientError as exc:
            err = exc.response["Error"]
            waiting = err["Code"] == "AccessDeniedException" or (
                err["Code"] == "ValidationException" and "role" in err.get("Message", "").lower()
            )
            if not waiting or i == attempts - 1:
                raise
            time.sleep(min(2 ** i, 15))
    raise AssertionError("unreachable")


def _halt(bedrock, arn: str) -> None:
    """Stop the job; a job already gone or already terminal needs nothing else."""
    try:
        bedrock.stop_model_invocation_job(jobIdentifier=arn)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ResourceNotFoundException":
            return
        if code == "ValidationException":
            if bedrock.get_model_invocation_job(jobIdentifier=arn)["status"] in _TERMINAL + ("Stopping",):
                return
        raise


def _wait(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {last!r}")
        time.sleep(2)


def _listed(bedrock, name: str) -> list:
    out = []
    for page in bedrock.get_paginator("list_model_invocation_jobs").paginate(nameContains=name):
        out.extend(page["invocationJobSummaries"])
    return out


def _put_records(s3, bucket: str) -> str:
    body = "\n".join(
        json.dumps({"recordId": f"Q{i:04d}", "modelInput": {"inputText": f"entry {i} of the set"}})
        for i in range(_RECORDS)
    )
    s3.put_object(Bucket=bucket, Key="in/records.jsonl", Body=body.encode())
    return f"s3://{bucket}/in/records.jsonl"


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateModelInvocationJob sent again with the same clientRequestToken and identical
    parameters returns the first job's ARN and creates no second job.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_CreateModelInvocationJob.html
    """
    bedrock = ctx.client("bedrock")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _make_bucket(ctx, s3)
    input_uri = _put_records(s3, bucket)
    role_arn = _make_role(ctx, iam, bucket)

    job_name = ctx.unique_name("sim2real-mij-idem-")
    token = ctx.unique_name("tok-").replace("_", "-")
    request = {
        "jobName": job_name, "roleArn": role_arn, "clientRequestToken": token,
        "modelId": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_MODEL_ID}",
        "inputDataConfig": {"s3InputDataConfig": {"s3Uri": input_uri}},
        "outputDataConfig": {"s3OutputDataConfig": {"s3Uri": f"s3://{bucket}/results/"}},
        "tags": _TAG,
    }

    first = _submit(lambda: bedrock.create_model_invocation_job(**request))["jobArn"]
    ctx.on_cleanup(lambda a=first: _halt(bedrock, a))
    _check_arn(ctx, first, "model-invocation-job")

    again = bedrock.create_model_invocation_job(**request)["jobArn"]
    if again != first:
        ctx.on_cleanup(lambda a=again: _halt(bedrock, a))
    assert again == first, f"the replayed request returned a different job ARN than the first call"

    bedrock.stop_model_invocation_job(jobIdentifier=first)
    final = _wait(
        lambda: bedrock.get_model_invocation_job(jobIdentifier=first),
        lambda r: r["status"] == "Stopped", "the job reaching Stopped", ctx.time_left() - 120,
    )
    assert final["clientRequestToken"] == token, (
        f"the job carries clientRequestToken {final['clientRequestToken']!r}, expected {token!r}"
    )

    owned = _wait(
        lambda: _listed(bedrock, job_name),
        lambda items: any(s["jobArn"] == first and s["status"] == "Stopped" for s in items),
        "the stopped job appearing in ListModelInvocationJobs", 180,
    )
    names = [s["jobName"] for s in owned]
    assert names == [job_name], f"jobs listed under the name: {names!r}, expected exactly one"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
