"""prompt-optimization-template-over-twenty-variables-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prompt-optimization-template-over-twenty-variables-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

_TERMINAL = ("Completed", "Failed", "PartiallyCompleted", "Stopped")


def _error(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the job was expected to be refused but was created: {result!r}")


_MODEL_ID = "amazon.nova-lite-v1:0"


def _text_model(bedrock) -> str:
    """The on-demand text model the jobs target, confirmed active in this Region's catalog."""
    active = {
        m["modelId"]
        for m in bedrock.list_foundation_models(
            byOutputModality="TEXT", byInferenceType="ON_DEMAND"
        )["modelSummaries"]
        if m.get("modelLifecycle", {}).get("status") == "ACTIVE"
    }
    assert _MODEL_ID in active, f"{_MODEL_ID} is not an active on-demand text model here"
    return _MODEL_ID


def _job_names(bedrock) -> set[str]:
    pages = bedrock.get_paginator("list_advanced_prompt_optimization_jobs").paginate()
    return {s["jobName"] for page in pages for s in page.get("jobSummaries", [])}


def _retire_job(bedrock, arn: str) -> None:
    """Stop the job, wait for a terminal status, then delete it and wait until it reads as gone."""
    try:
        status = bedrock.get_advanced_prompt_optimization_job(jobIdentifier=arn)["jobStatus"]
        if status not in _TERMINAL and status != "Stopping":
            bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 600
    while True:
        status = bedrock.get_advanced_prompt_optimization_job(jobIdentifier=arn)["jobStatus"]
        if status in _TERMINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {status!r} 600 s after the stop")
        time.sleep(2)
    failed = bedrock.batch_delete_advanced_prompt_optimization_job(jobIdentifiers=[arn])["errors"]
    if failed:
        raise AssertionError(f"BatchDeleteAdvancedPromptOptimizationJob refused: {failed!r}")
    deadline = time.monotonic() + 120
    while True:
        try:
            bedrock.get_advanced_prompt_optimization_job(jobIdentifier=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("job still readable 120 s after its delete")
        time.sleep(2)


def _empty_bucket_and_delete(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"objects not deleted: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _input(count: int) -> bytes:
    """One template with ``count`` text placeholders, each given a value in its own object."""
    names = [f"field{n:02d}" for n in range(count)]
    line = {
        "version": "bedrock-2026-05-14",
        "templateId": "many-variables",
        "promptTemplate": "List these values in order: "
        + " ".join("{{" + name + "}}" for name in names),
        "evaluationSamples": [
            {
                "inputVariables": [{name: name.upper()} for name in names],
                "referenceResponse": " ".join(name.upper() for name in names),
            }
        ],
    }
    return json.dumps(line).encode()


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A prompt optimization template with 21 text variables is refused at job creation and no job is
    created, while 20, the documented maximum per template, start a job.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/advanced-prompt-optimization-input.html
    """
    bedrock = ctx.client("bedrock")
    s3 = ctx.client("s3")
    model_id = _text_model(bedrock)

    bucket = ctx.unique_name("sim2real-apo-vars-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda: _empty_bucket_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key="over/input.jsonl", Body=_input(21))
    s3.put_object(Bucket=bucket, Key="at/input.jsonl", Body=_input(20))

    refused_name = ctx.unique_name("sim2real-apo-over-")
    code, message = _error(
        lambda: bedrock.create_advanced_prompt_optimization_job(
            jobName=refused_name,
            inputConfig={"s3Uri": f"s3://{bucket}/over/input.jsonl"},
            outputConfig={"s3Uri": f"s3://{bucket}/over/out/"},
            modelConfigurations=[{"modelId": model_id}],
            tags=[{"key": "sim2real", "value": CHECK}],
        )
    )
    expected = "Entry 0 inputVariables count (21) exceeds limit of 20"
    assert (code, message) == ("ValidationException", expected), (
        f"a template with text variables numbering 21 was refused with {code!r}: {message!r}"
    )

    accepted_name = ctx.unique_name("sim2real-apo-at-")
    arn = bedrock.create_advanced_prompt_optimization_job(
        jobName=accepted_name,
        inputConfig={"s3Uri": f"s3://{bucket}/at/input.jsonl"},
        outputConfig={"s3Uri": f"s3://{bucket}/at/out/"},
        modelConfigurations=[{"modelId": model_id}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["jobArn"]
    ctx.on_cleanup(lambda: _retire_job(bedrock, arn))

    job = bedrock.get_advanced_prompt_optimization_job(jobIdentifier=arn)
    assert job["inputConfig"]["s3Uri"] == f"s3://{bucket}/at/input.jsonl", (
        f"the job reads {job['inputConfig']!r}, not the at-limit input"
    )

    # The job list may trail the create; poll until the accepted job is listed.
    deadline = time.monotonic() + 60
    names = _job_names(bedrock)
    while accepted_name not in names and time.monotonic() < deadline:
        time.sleep(2)
        names = _job_names(bedrock)
    assert accepted_name in names, "the at-limit job never appeared in the job list"
    assert refused_name not in names, "the refused over-limit job appears in the job list"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
