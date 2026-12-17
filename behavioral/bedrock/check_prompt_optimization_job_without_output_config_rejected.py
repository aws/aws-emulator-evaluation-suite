"""prompt-optimization-job-without-output-config-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prompt-optimization-job-without-output-config-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

_INPUT_KEY = "templates/prompts.jsonl"
_TERMINAL = ("Completed", "Failed", "PartiallyCompleted", "Stopped")
# A public catalog text model that the Region serves on demand.
_MODEL_ID = "amazon.nova-lite-v1:0"


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-aporeq-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every object the job or the check wrote, then the bucket."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"DeleteObjects left {len(errors)} object(s)")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _job_names(bedrock) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {}
    while True:
        page = bedrock.list_advanced_prompt_optimization_jobs(maxResults=100, **kwargs)
        names.update(j["jobName"] for j in page["jobSummaries"])
        if not page.get("nextToken"):
            return names
        kwargs = {"nextToken": page["nextToken"]}


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f} s; last read {got!r}")
        time.sleep(2.0)


def _status_or_gone(bedrock, job_arn: str) -> str:
    try:
        return bedrock.get_advanced_prompt_optimization_job(jobIdentifier=job_arn)["jobStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _retire_job(bedrock, job_arn: str) -> None:
    """Stop the job if it still runs, wait for a terminal state, then delete it and wait it out."""
    status = _status_or_gone(bedrock, job_arn)
    if status == "GONE":
        return
    if status == "InProgress":
        bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=job_arn)
    status = _poll(
        lambda: _status_or_gone(bedrock, job_arn),
        lambda s: s in _TERMINAL or s in ("GONE", "Deleting"),
        600.0,
        "a terminal job state",
    )
    if status in _TERMINAL:
        bedrock.batch_delete_advanced_prompt_optimization_job(jobIdentifiers=[job_arn])
    _poll(lambda: _status_or_gone(bedrock, job_arn), lambda s: s == "GONE", 300.0, "job deletion")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAdvancedPromptOptimizationJob refuses a request without outputConfig and starts no
    job; the same request with an output location starts the job under that name.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_CreateAdvancedPromptOptimizationJob.html
    """
    bedrock = ctx.client("bedrock")
    # Let the omitted required member reach the service instead of failing in the SDK.
    raw = ctx.client("bedrock", config=Config(parameter_validation=False))
    s3 = ctx.client("s3")

    bucket = _make_bucket(ctx, s3)
    template = {
        "version": "bedrock-2026-05-14",
        "templateId": "greeting",
        "promptTemplate": "Write a one-line greeting for {{person}}.",
        "evaluationSamples": [{"inputVariables": [{"person": "a new colleague"}]}],
    }
    s3.put_object(Bucket=bucket, Key=_INPUT_KEY, Body=json.dumps(template).encode())

    name = ctx.unique_name("sim2real-aporeq-")
    request = {
        "jobName": name,
        "inputConfig": {"s3Uri": f"s3://{bucket}/{_INPUT_KEY}"},
        "modelConfigurations": [{"modelId": _MODEL_ID}],
        "tags": [{"key": "sim2real", "value": CHECK}],
    }

    try:
        made = raw.create_advanced_prompt_optimization_job(**request)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda arn=made["jobArn"]: _retire_job(bedrock, arn))
        raise AssertionError(f"a request without outputConfig started job {made['jobArn']!r}")
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'outputConfig' failed to satisfy constraint: "
        "Member must not be null",
    )
    assert got == expected, (
        f"request without outputConfig gave {got!r}"
    )
    assert name not in _job_names(bedrock), (
        f"ListAdvancedPromptOptimizationJobs lists {name!r} although its create was refused"
    )

    output_uri = f"s3://{bucket}/results/"
    job_arn = bedrock.create_advanced_prompt_optimization_job(
        outputConfig={"s3Uri": output_uri}, **request
    )["jobArn"]
    ctx.on_cleanup(lambda arn=job_arn: _retire_job(bedrock, arn))

    job = bedrock.get_advanced_prompt_optimization_job(jobIdentifier=job_arn)
    assert (job["jobName"], job["outputConfig"]["s3Uri"]) == (name, output_uri), (
        f"job reads back name {job['jobName']!r} and output {job['outputConfig']!r}"
    )
    _poll(lambda: name in _job_names(bedrock), bool, 60.0, "the started job in the job list")

    _retire_job(bedrock, job_arn)
    gone = _status_or_gone(bedrock, job_arn)
    assert gone == "GONE", f"deleted job still reads with status {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
