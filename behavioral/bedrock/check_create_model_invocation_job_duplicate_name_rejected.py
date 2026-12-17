"""create-model-invocation-job-duplicate-name-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-model-invocation-job-duplicate-name-rejected"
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
    bucket = ctx.unique_name("sim2real-mij-dup-").lower()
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
    name = ctx.unique_name("sim2real-mij-dup-role-")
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


def _refusal(ctx, bedrock, request: dict) -> tuple:
    """``(code, message)`` of the refused create; a job it unexpectedly makes is still stopped."""
    try:
        made = bedrock.create_model_invocation_job(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(lambda a=made["jobArn"]: _halt(bedrock, a))
    raise AssertionError("expected a refusal, but the create succeeded and returned a job")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateModelInvocationJob naming a job that already exists is refused under a fresh token and
    creates nothing, while the same request under an unused name creates the job.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_CreateModelInvocationJob.html
    """
    bedrock = ctx.client("bedrock")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _make_bucket(ctx, s3)
    body = "\n".join(
        json.dumps({"recordId": f"D{i:04d}", "modelInput": {"inputText": f"phrase {i}"}})
        for i in range(_RECORDS)
    )
    s3.put_object(Bucket=bucket, Key="in/records.jsonl", Body=body.encode())
    role_arn = _make_role(ctx, iam, bucket)

    def _request(name: str) -> dict:
        return {
            "jobName": name, "roleArn": role_arn,
            "clientRequestToken": ctx.unique_name("tok-").replace("_", "-"),
            "modelId": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_MODEL_ID}",
            "inputDataConfig": {"s3InputDataConfig": {"s3Uri": f"s3://{bucket}/in/records.jsonl"}},
            "outputDataConfig": {"s3OutputDataConfig": {"s3Uri": f"s3://{bucket}/results/"}},
            "tags": _TAG,
        }

    taken = ctx.unique_name("sim2real-mij-dup-a-")
    first = _submit(lambda: bedrock.create_model_invocation_job(**_request(taken)))["jobArn"]
    ctx.on_cleanup(lambda a=first: _halt(bedrock, a))
    _check_arn(ctx, first, "model-invocation-job")

    got = _refusal(ctx, bedrock, _request(taken))
    assert got == ("ConflictException", "The provided job name is currently in use."), (
        f"a second job under a name already in use answered {got!r}"
    )

    # The legal neighbour: the identical request under a name nobody holds starts a job.
    free = ctx.unique_name("sim2real-mij-dup-b-")
    other = bedrock.create_model_invocation_job(**_request(free))["jobArn"]
    ctx.on_cleanup(lambda a=other: _halt(bedrock, a))
    _check_arn(ctx, other, "model-invocation-job")
    assert other != first, "the request under a free name returned the existing job's ARN"

    for arn in (first, other):
        bedrock.stop_model_invocation_job(jobIdentifier=arn)
        _wait(lambda a=arn: bedrock.get_model_invocation_job(jobIdentifier=a)["status"],
              lambda st: st == "Stopped", "each job reaching Stopped", ctx.time_left() - 150)

    holders = _wait(lambda: _listed(bedrock, taken),
                    lambda items: any(s["jobArn"] == first for s in items),
                    "the first job appearing in ListModelInvocationJobs", 180)
    named = [(s["jobArn"] == first, s["jobName"]) for s in holders]
    assert named == [(True, taken)], (
        f"jobs listed under the contested name: {named!r}, expected only the first job"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
