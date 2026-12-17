"""prompt-optimization-job-same-client-token-returns-one-job."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prompt-optimization-job-same-client-token-returns-one-job"
GROUP = "idempotency"
SERVICES = ["bedrock"]

_MODEL_ID = "amazon.nova-lite-v1:0"
_TERMINAL = ("Completed", "Failed", "PartiallyCompleted", "Stopped")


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


def _bucket(ctx, s3) -> str:
    """A tagged scratch bucket, emptied and deleted at cleanup."""
    name = ctx.unique_name("sim2real-apoidem-").lower()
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


def _text_model_arn(bedrock) -> str:
    """The ARN the catalogue gives Amazon Nova Lite, a public on-demand text model."""
    details = bedrock.get_foundation_model(modelIdentifier=_MODEL_ID)["modelDetails"]
    assert details["modelLifecycle"]["status"] == "ACTIVE", (
        f"{_MODEL_ID} is {details['modelLifecycle']['status']!r} in this Region's catalogue"
    )
    return details["modelArn"]


def _status(bedrock, arn: str) -> str:
    return bedrock.get_advanced_prompt_optimization_job(jobIdentifier=arn)["jobStatus"]


def _budget_s(ctx, reserve_s: float) -> float:
    """Seconds a wait may take: the runner's time left less ``reserve_s``."""
    left = ctx.time_left()
    return 600.0 if left is None else max(left - reserve_s, 10.0)


def _settle_and_delete(bedrock, arn: str, budget_s: float) -> None:
    """Stop the job if it runs, wait for a terminal status, then delete it."""
    deadline = time.monotonic() + budget_s
    status = _status(bedrock, arn)
    if status == "Deleting":
        _wait_gone(bedrock, arn, deadline)
        return
    if status == "InProgress":
        bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=arn)
    while status not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {status!r} after {budget_s}s; not deleted")
        time.sleep(2)
        status = _status(bedrock, arn)
    failed = bedrock.batch_delete_advanced_prompt_optimization_job(jobIdentifiers=[arn])["errors"]
    if failed:
        raise AssertionError(f"BatchDelete left the job undeleted: {failed!r}")
    _wait_gone(bedrock, arn, deadline)


def _wait_gone(bedrock, arn: str, deadline: float) -> None:
    """Poll until the deleted job reads not-found, so what it used outlives it."""
    while True:
        try:
            bedrock.get_advanced_prompt_optimization_job(jobIdentifier=arn)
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
        kwargs = {"maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        resp = bedrock.list_advanced_prompt_optimization_jobs(**kwargs)
        arns.extend(j["jobArn"] for j in resp["jobSummaries"] if j["jobName"] == name)
        token = resp.get("nextToken")
        if not token:
            return arns
    raise AssertionError("ListAdvancedPromptOptimizationJobs still paging after 50 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating CreateAdvancedPromptOptimizationJob with the same clientToken and parameters
    returns the first job's ARN and creates no second job.
    """
    bedrock = ctx.client("bedrock")
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    sample = {
        "version": "bedrock-2026-05-14",
        "templateId": "idem-template",
        "promptTemplate": "State the colour named in this sentence: {{sentence}}",
        "evaluationSamples": [{"inputVariables": [{"sentence": "The door is painted blue."}]}],
    }
    s3.put_object(Bucket=bucket, Key="in/prompts.jsonl", Body=json.dumps(sample).encode())

    name = ctx.unique_name("sim2real-apoidem-")
    token = uuid.uuid4().hex
    request = {
        "jobName": name,
        "clientToken": token,
        "inputConfig": {"s3Uri": f"s3://{bucket}/in/prompts.jsonl"},
        "outputConfig": {"s3Uri": f"s3://{bucket}/out/"},
        "modelConfigurations": [{"modelId": _text_model_arn(bedrock)}],
        "tags": [{"key": "sim2real", "value": CHECK}],
    }

    first_arn = bedrock.create_advanced_prompt_optimization_job(**request)["jobArn"]
    ctx.on_cleanup(
        _teardown(
            lambda a=first_arn: _settle_and_delete(bedrock, a, _budget_s(ctx, 20)),
            "ResourceNotFoundException",
        )
    )
    replay = bedrock.create_advanced_prompt_optimization_job(**request)
    if replay["jobArn"] != first_arn:
        ctx.on_cleanup(
            _teardown(
                lambda a=replay["jobArn"]: _settle_and_delete(bedrock, a, _budget_s(ctx, 20)),
                "ResourceNotFoundException",
            )
        )
    assert replay["jobArn"] == first_arn, (
        "the repeated request returned a different job ARN than the first call"
    )

    got = bedrock.get_advanced_prompt_optimization_job(jobIdentifier=first_arn)
    assert got["jobName"] == name, f"GetAdvancedPromptOptimizationJob name was {got['jobName']!r}"

    deadline = time.monotonic() + 60
    named = _jobs_named(bedrock, name)
    while not named and time.monotonic() < deadline:
        time.sleep(2)
        named = _jobs_named(bedrock, name)
    assert named == [first_arn], (
        f"ListAdvancedPromptOptimizationJobs shows {len(named)} job(s) named {name!r}, expected 1"
    )

    # The job keeps writing to the bucket until it is terminal, so it settles before cleanup.
    _settle_and_delete(bedrock, first_arn, _budget_s(ctx, 90))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
