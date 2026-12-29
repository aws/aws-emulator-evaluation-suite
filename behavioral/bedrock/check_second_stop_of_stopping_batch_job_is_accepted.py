"""second-stop-of-stopping-batch-job-is-accepted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-stop-of-stopping-batch-job-is-accepted"
GROUP = "state-machine"
SERVICES = ["bedrock"]

_MODEL = "amazon.titan-embed-text-v2:0"
# A batch job for this model needs at least this many records.
_RECORD_COUNT = 100
_TERMINAL = frozenset({"Completed", "PartiallyCompleted", "Failed", "Stopped", "Expired"})


def _job_status(bedrock, arn: str) -> str:
    return bedrock.get_model_invocation_job(jobIdentifier=arn)["status"]


def _until_terminal(ctx, bedrock, arn: str, cap_s: float) -> str:
    """Read the job until its status is terminal, within the time the run has left."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    deadline = time.monotonic() + cap
    status = _job_status(bedrock, arn)
    while status not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"the batch job was still {status!r} at the end of the wait")
        time.sleep(2.0)
        status = _job_status(bedrock, arn)
    return status


def _own_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-twostop-").lower()
    config = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **config)

    def _drop_bucket() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                for item in page.get("Contents", []):
                    s3.delete_object(Bucket=bucket, Key=item["Key"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop_bucket)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _bedrock_role(ctx, iam, bucket: str) -> str:
    """A role only Bedrock in this account assumes, limited to this check's bucket."""
    role = ctx.unique_name("sim2real-twostop-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _drop_role() -> None:
        for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName="records"),
                     lambda: iam.delete_role(RoleName=role)):
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise

    ctx.on_cleanup(_drop_role)
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="records", PolicyDocument=json.dumps(policy))
    return arn


def _start_job(ctx, bedrock, role_arn: str, bucket: str) -> str:
    """Create the job, retrying only the refusal a role not yet visible to Bedrock draws."""
    request = {
        "jobName": ctx.unique_name("sim2real-twostop-"),
        "roleArn": role_arn,
        "modelId": _MODEL,
        "inputDataConfig": {"s3InputDataConfig": {"s3Uri": f"s3://{bucket}/input/lines.jsonl"}},
        "outputDataConfig": {"s3OutputDataConfig": {"s3Uri": f"s3://{bucket}/output/"}},
        "tags": [{"key": "sim2real", "value": CHECK}],
    }
    for attempt in range(8):
        try:
            return bedrock.create_model_invocation_job(**request)["jobArn"]
        except ClientError as exc:
            text = exc.response["Error"].get("Message", "").lower()
            if exc.response["Error"]["Code"] != "ValidationException" or "role" not in text:
                raise
            if attempt == 7:
                raise
            # IAM propagation has no readable condition; this bounded retry decides it.
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("unreachable")


def _end_job(ctx, bedrock, arn: str) -> None:
    """Stop the job if it still runs and wait for a terminal status before its role goes."""
    try:
        if _job_status(bedrock, arn) not in _TERMINAL:
            bedrock.stop_model_invocation_job(jobIdentifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _until_terminal(ctx, bedrock, arn, 300.0)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A second stop sent right after a batch job's first stop was accepted is itself accepted
    rather than refused, returns no members, and the job still ends Stopped.
    """
    bedrock = ctx.client("bedrock")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = _own_bucket(ctx, s3)
    body = "\n".join(
        json.dumps({"recordId": f"L{n:04d}",
                    "modelInput": {"inputText": f"Shelf {n} holds a red umbrella.", "dimensions": 256}})
        for n in range(_RECORD_COUNT)
    )
    s3.put_object(Bucket=bucket, Key="input/lines.jsonl", Body=body.encode())
    role_arn = _bedrock_role(ctx, iam, bucket)

    arn = _start_job(ctx, bedrock, role_arn, bucket)
    ctx.on_cleanup(lambda a=arn: _end_job(ctx, bedrock, a))

    first = bedrock.stop_model_invocation_job(jobIdentifier=arn)
    assert first["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"the first stop answered {first['ResponseMetadata']['HTTPStatusCode']!r}, not 200"
    )
    second = bedrock.stop_model_invocation_job(jobIdentifier=arn)
    assert second["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"the repeated stop answered {second['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert set(second) == {"ResponseMetadata"}, (
        f"the repeated stop returned members {sorted(set(second) - {'ResponseMetadata'})!r}"
    )

    final = _until_terminal(ctx, bedrock, arn, 900.0)
    assert final == "Stopped", f"the twice-stopped job ended {final!r}, not Stopped"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
