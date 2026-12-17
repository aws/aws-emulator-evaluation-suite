"""create-model-invocation-job-token-reused-under-another-name-starts-a-second-job."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-model-invocation-job-token-reused-under-another-name-starts-a-second-job"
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
    bucket = ctx.unique_name("sim2real-mij-tok-").lower()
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
    name = ctx.unique_name("sim2real-mij-tok-role-")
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


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A clientRequestToken replayed with a changed jobName does not return the first job: it
    starts a second job under the new name, and each job keeps its own name and the shared token.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_CreateModelInvocationJob.html
    """
    bedrock = ctx.client("bedrock")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _make_bucket(ctx, s3)
    body = "\n".join(
        json.dumps({"recordId": f"T{i:04d}", "modelInput": {"inputText": f"sample text {i}"}})
        for i in range(_RECORDS)
    )
    s3.put_object(Bucket=bucket, Key="in/records.jsonl", Body=body.encode())
    role_arn = _make_role(ctx, iam, bucket)

    def _request(name: str) -> dict:
        return {
            "jobName": name, "roleArn": role_arn, "clientRequestToken": token,
            "modelId": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_MODEL_ID}",
            "inputDataConfig": {"s3InputDataConfig": {"s3Uri": f"s3://{bucket}/in/records.jsonl"}},
            "outputDataConfig": {"s3OutputDataConfig": {"s3Uri": f"s3://{bucket}/results/"}},
            "tags": _TAG,
        }

    first_name = ctx.unique_name("sim2real-mij-tok-a-")
    second_name = ctx.unique_name("sim2real-mij-tok-b-")
    token = ctx.unique_name("tok-").replace("_", "-")

    first = _submit(lambda: bedrock.create_model_invocation_job(**_request(first_name)))["jobArn"]
    ctx.on_cleanup(lambda a=first: _halt(bedrock, a))
    _check_arn(ctx, first, "model-invocation-job")

    second = bedrock.create_model_invocation_job(**_request(second_name))["jobArn"]
    if second != first:
        ctx.on_cleanup(lambda a=second: _halt(bedrock, a))
    _check_arn(ctx, second, "model-invocation-job")
    assert second != first, "the request with a changed jobName returned the first job's ARN"

    finals = {}
    for arn in (first, second):
        bedrock.stop_model_invocation_job(jobIdentifier=arn)
        finals[arn] = _wait(
            lambda a=arn: bedrock.get_model_invocation_job(jobIdentifier=a),
            lambda r: r["status"] == "Stopped", "each job reaching Stopped", ctx.time_left() - 150,
        )
    seen = {arn: (r["jobName"], r["clientRequestToken"]) for arn, r in finals.items()}
    assert seen == {first: (first_name, token), second: (second_name, token)}, (
        f"(name, token) per job is {list(seen.values())!r}, expected "
        f"{[(first_name, token), (second_name, token)]!r}"
    )

    for name, arn in ((first_name, first), (second_name, second)):
        _wait(lambda n=name: _listed(bedrock, n),
              lambda items, a=arn: [s["jobArn"] for s in items] == [a],
              f"exactly the job named {name!r} being listed under that name", 180)

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
