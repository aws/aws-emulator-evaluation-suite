"""evaluation-job-identical-token-replay-rejected-as-kms-conflict."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "evaluation-job-identical-token-replay-rejected-as-kms-conflict"
GROUP = "idempotency"
SERVICES = ["bedrock"]

_MODEL_ID = "amazon.nova-lite-v1:0"
_TERMINAL = ("Completed", "Failed", "Stopped")
_POLICY = "evaluation-job-access"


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


def _budget_s(ctx, reserve_s: float) -> float:
    """Seconds a wait may take: the runner's time left less ``reserve_s``."""
    left = ctx.time_left()
    return 600.0 if left is None else max(left - reserve_s, 10.0)


def _output_bucket(ctx, s3) -> str:
    """A tagged bucket for the job's results, emptied and deleted at cleanup."""
    name = ctx.unique_name("sim2real-evalidem-").lower()
    # Not a Region pin: S3 refuses a LocationConstraint of us-east-1, so only there it is omitted.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def empty_and_delete() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"{len(errors)} object(s) could not be deleted: {errors[:2]!r}")
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _service_role(ctx, iam, bucket: str, model_arn: str) -> str:
    """A role Bedrock assumes to invoke the one model and write to the one bucket."""
    name = ctx.unique_name("sim2real-evalidem-")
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
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {"Effect": "Allow", "Action": ["bedrock:InvokeModel"], "Resource": model_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName=_POLICY, PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_POLICY), "NoSuchEntity")
    )
    return arn


def _create_once_role_usable(bedrock, request: dict) -> dict:
    """CreateEvaluationJob, retried with backoff only while Bedrock cannot yet assume the new role.

    Each attempt carries a fresh clientRequestToken, so the token of the request that
    succeeds was never seen by a refused one. Returns the request that succeeded and its ARN.
    """
    delay = 2.0
    for attempt in range(8):
        sent = {**request, "clientRequestToken": uuid.uuid4().hex}
        try:
            return {"request": sent, "arn": bedrock.create_evaluation_job(**sent)["jobArn"]}
        except ClientError as exc:
            err = exc.response["Error"]
            unassumable = err["Code"] == "ValidationException" and (
                "access denied exception when attempting to assume roleArn" in err.get("Message", "")
            )
            if not unassumable or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable: the retry loop returns or raises")


def _settle_and_delete(bedrock, arn: str, budget_s: float) -> None:
    """Stop the job if it runs, wait for a terminal status, then delete it."""
    deadline = time.monotonic() + budget_s
    status = bedrock.get_evaluation_job(jobIdentifier=arn)["status"]
    if status == "Deleting":
        _wait_gone(bedrock, arn, deadline)
        return
    if status == "InProgress":
        bedrock.stop_evaluation_job(jobIdentifier=arn)
    while status not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluation job still {status!r} after {budget_s:.0f}s; not deleted")
        time.sleep(2)
        status = bedrock.get_evaluation_job(jobIdentifier=arn)["status"]
    errors = bedrock.batch_delete_evaluation_job(jobIdentifiers=[arn])["errors"]
    if errors:
        raise AssertionError(f"BatchDeleteEvaluationJob left the job undeleted: {errors!r}")
    _wait_gone(bedrock, arn, deadline)


def _wait_gone(bedrock, arn: str, deadline: float) -> None:
    """Poll until the deleted job reads not-found, so what it used outlives it."""
    while True:
        try:
            bedrock.get_evaluation_job(jobIdentifier=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted job still reads back; its bucket and role are kept")
        time.sleep(2)


def _jobs_named(bedrock, name: str) -> list[str]:
    arns, token = [], None
    for _ in range(50):
        kwargs = {"nameContains": name, "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        resp = bedrock.list_evaluation_jobs(**kwargs)
        arns.extend(j["jobArn"] for j in resp["jobSummaries"] if j["jobName"] == name)
        token = resp.get("nextToken")
        if not token:
            return arns
    raise AssertionError("ListEvaluationJobs still paging after 50 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateEvaluationJob repeated with the same clientRequestToken and identical parameters, no
    key in either, is refused with ConflictException naming KmsKeyId, and no second job starts.
    """
    bedrock = ctx.client("bedrock")
    model_arn = bedrock.get_foundation_model(modelIdentifier=_MODEL_ID)["modelDetails"]["modelArn"]
    bucket = _output_bucket(ctx, ctx.client("s3"))
    role_arn = _service_role(ctx, ctx.client("iam"), bucket, model_arn)

    name = ctx.unique_name("sim2real-evalidem-").lower()
    request = {
        "jobName": name,
        "roleArn": role_arn,
        "evaluationConfig": {
            "automated": {
                "datasetMetricConfigs": [{
                    "taskType": "QuestionAndAnswer",
                    "dataset": {"name": "Builtin.BoolQ"},
                    "metricNames": ["Builtin.Accuracy"],
                }]
            }
        },
        "inferenceConfig": {"models": [{"bedrockModel": {"modelIdentifier": model_arn}}]},
        "outputDataConfig": {"s3Uri": f"s3://{bucket}/results/"},
        "jobTags": [{"key": "sim2real", "value": CHECK}],
    }

    created = _create_once_role_usable(bedrock, request)
    first_arn, request = created["arn"], created["request"]
    ctx.on_cleanup(
        _teardown(
            lambda a=first_arn: _settle_and_delete(bedrock, a, _budget_s(ctx, 20)),
            "ResourceNotFoundException",
        )
    )

    try:
        replay = bedrock.create_evaluation_job(**request)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        if replay["jobArn"] != first_arn:
            ctx.on_cleanup(
                _teardown(
                    lambda a=replay["jobArn"]: _settle_and_delete(bedrock, a, _budget_s(ctx, 20)),
                    "ResourceNotFoundException",
                )
            )
        raise AssertionError(f"the identical replay was accepted: {replay!r}")
    expected = (
        "The request with same token already exist. "
        "You can't submit same request with [KmsKeyId] fields changed."
    )
    assert (code, message) == ("ConflictException", expected), (
        f"the identical replay was refused with {(code, message)!r}"
    )

    got = bedrock.get_evaluation_job(jobIdentifier=first_arn)
    assert got["jobName"] == name, f"GetEvaluationJob name was {got['jobName']!r}, expected {name!r}"

    named = _jobs_named(bedrock, name)
    deadline = time.monotonic() + 60
    while not named and time.monotonic() < deadline:
        time.sleep(2)
        named = _jobs_named(bedrock, name)
    assert named == [first_arn], f"ListEvaluationJobs shows {len(named)} job(s) named {name!r}, expected 1"

    # The job writes to the bucket and uses the role until it is terminal, so it settles first.
    _settle_and_delete(bedrock, first_arn, _budget_s(ctx, 90))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
