"""model-evaluation-job-customer-key-by-bare-id-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "model-evaluation-job-customer-key-by-bare-id-rejected"
GROUP = "encryption"
SERVICES = ["bedrock", "kms"]

_JUDGED_MODEL = "amazon.nova-lite-v1:0"
_DONE = ("Completed", "Failed", "Stopped")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _results_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-evkey-").lower()
    # Not a Region pin: S3 refuses a us-east-1 LocationConstraint, so there it is left out.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def purge() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objs:
                failed = s3.delete_objects(Bucket=name, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise AssertionError(f"{len(failed)} result object(s) were not deleted")
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(purge, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _key(ctx, kms) -> dict:
    """A key whose policy keeps account control and lets Bedrock use it for evaluation jobs only."""
    job_arns = f"arn:aws:bedrock:{ctx.region}:{ctx.account}:evaluation-job/*"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AccountControl",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "EvaluationJobData",
                "Effect": "Allow",
                "Principal": {"Service": "bedrock.amazonaws.com"},
                "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
                "Resource": "*",
                "Condition": {
                    "ArnLike": {
                        "kms:EncryptionContext:evaluationJobArn": job_arns,
                        "aws:SourceArn": job_arns,
                    }
                },
            },
            {
                "Sid": "EvaluationJobDescribe",
                "Effect": "Allow",
                "Principal": {"Service": "bedrock.amazonaws.com"},
                "Action": "kms:DescribeKey",
                "Resource": "*",
                "Condition": {"ArnLike": {"aws:SourceArn": job_arns}},
            },
        ],
    }
    meta = kms.create_key(
        Description="sim2real evaluation job key",
        Policy=json.dumps(policy),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=meta["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    return meta


def _job_role(ctx, iam, bucket: str, model_arn: str, key_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-evrole-")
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
    ctx.on_cleanup(_teardown(lambda r=name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": model_arn},
            {"Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"],
             "Resource": key_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="evaluation", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _teardown(lambda r=name: iam.delete_role_policy(RoleName=r, PolicyName="evaluation"), "NoSuchEntity")
    )
    return arn


def _settle_then_delete(bedrock, arn: str, budget_s: float) -> None:
    """Stop a running job, wait for it to finish, delete it and wait until it reads not-found."""
    deadline = time.monotonic() + budget_s
    status = bedrock.get_evaluation_job(jobIdentifier=arn)["status"]
    if status == "InProgress":
        bedrock.stop_evaluation_job(jobIdentifier=arn)
    while status not in _DONE and status != "Deleting":
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluation job still {status!r}; left undeleted")
        time.sleep(2)
        status = bedrock.get_evaluation_job(jobIdentifier=arn)["status"]
    if status != "Deleting":
        failed = bedrock.batch_delete_evaluation_job(jobIdentifiers=[arn])["errors"]
        if failed:
            raise AssertionError(f"BatchDeleteEvaluationJob refused the delete: {failed!r}")
    while True:
        try:
            bedrock.get_evaluation_job(jobIdentifier=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted evaluation job still reads back")
        time.sleep(2)


def _left(ctx, reserve: float) -> float:
    left = ctx.time_left()
    return 600.0 if left is None else max(left - reserve, 10.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateEvaluationJob refuses a customer key named by its bare key id with ValidationException,
    while the same job naming the key by ARN runs and keeps reporting that ARN once it ends.
    """
    bedrock = ctx.client("bedrock")
    kms = ctx.client("kms")
    model_arn = bedrock.get_foundation_model(modelIdentifier=_JUDGED_MODEL)["modelDetails"]["modelArn"]
    bucket = _results_bucket(ctx, ctx.client("s3"))
    key = _key(ctx, kms)
    role_arn = _job_role(ctx, ctx.client("iam"), bucket, model_arn, key["Arn"])

    def request(job_name: str, key_ref: str) -> dict:
        return {
            "jobName": job_name,
            "roleArn": role_arn,
            "customerEncryptionKeyId": key_ref,
            "evaluationConfig": {"automated": {"datasetMetricConfigs": [{
                "taskType": "QuestionAndAnswer",
                "dataset": {"name": "Builtin.BoolQ"},
                "metricNames": ["Builtin.Accuracy"],
            }]}},
            "inferenceConfig": {"models": [{"bedrockModel": {"modelIdentifier": model_arn}}]},
            "outputDataConfig": {"s3Uri": f"s3://{bucket}/results/"},
            "jobTags": [{"key": "sim2real", "value": CHECK}],
        }

    def create(body: dict) -> str:
        arn = bedrock.create_evaluation_job(**body, clientRequestToken=uuid.uuid4().hex)["jobArn"]
        ctx.on_cleanup(
            _teardown(lambda a=arn: _settle_then_delete(bedrock, a, _left(ctx, 20)), "ResourceNotFoundException")
        )
        return arn

    name = ctx.unique_name("sim2real-xsvc-evkey-").lower()
    # Bedrock cannot assume a just-created role at once; only that refusal is waited out.
    arn, delay = None, 2.0
    for attempt in range(8):
        try:
            arn = create(request(name, key["Arn"]))
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume" not in err.get("Message", "") or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    shape = rf"arn:[^:]+:bedrock:{re.escape(ctx.region)}:{ctx.account}:evaluation-job/[a-z0-9]{{12}}"
    assert re.fullmatch(shape, arn), f"jobArn has an unexpected shape: {arn!r}"

    bare_name = ctx.unique_name("sim2real-xsvc-evbare-").lower()
    try:
        stray = create(request(bare_name, key["KeyId"]))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"the job naming the bare key id was accepted: {stray!r}")
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{key['KeyId']}' at 'customerEncryptionKeyId' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: "
        "arn:aws(-[^:]+)?:kms:[a-zA-Z0-9-]*:[0-9]{12}:((key/[a-zA-Z0-9-]{36})|(alias/[a-zA-Z0-9-_/]+))",
    )
    assert got == expected, f"the bare key id was refused with {got!r}"
    listed = [j["jobName"] for j in bedrock.list_evaluation_jobs(nameContains=bare_name)["jobSummaries"]]
    assert listed == [], f"ListEvaluationJobs shows {len(listed)} job(s) under the refused name"

    job = bedrock.get_evaluation_job(jobIdentifier=arn)
    if job["status"] == "InProgress":
        bedrock.stop_evaluation_job(jobIdentifier=arn)
    deadline = time.monotonic() + _left(ctx, 120)
    while job["status"] not in _DONE:
        assert time.monotonic() < deadline, f"the job asked to stop is still {job['status']!r}"
        time.sleep(2)
        job = bedrock.get_evaluation_job(jobIdentifier=arn)
    assert job.get("customerEncryptionKeyId") == key["Arn"], (
        f"the job that ended {job['status']!r} reports customerEncryptionKeyId "
        f"{job.get('customerEncryptionKeyId')!r}, "
        "expected the key ARN it was created with"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
