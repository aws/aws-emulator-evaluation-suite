"""prompt-optimization-input-file-over-size-limit-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prompt-optimization-input-file-over-size-limit-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

_LIMIT_BYTES = 50 * 1024 * 1024
_TERMINAL = ("Completed", "Failed", "PartiallyCompleted", "Stopped")


def _error(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the job was expected to be refused but was created: {result!r}")


def _padded_input(size: int) -> bytes:
    """One small template line, widened to exactly ``size`` bytes with insignificant JSON spaces."""
    head = '{"version": "bedrock-2026-05-14",'
    tail = json.dumps(
        {
            "templateId": "size-probe",
            "promptTemplate": "Reply with the word given: {{word}}",
            "evaluationSamples": [
                {"inputVariables": [{"word": "harbour"}], "referenceResponse": "harbour"}
            ],
        }
    )[1:]
    pad = size - len(head) - len(tail)
    assert pad > 0, f"template is longer than {size} bytes"
    body = (head + " " * pad + tail).encode()
    assert len(body) == size, f"built {len(body)} bytes, wanted {size}"
    return body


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


def _delete_bucket(s3, bucket: str) -> None:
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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A prompt optimization input file one byte over 50 MB is refused at job creation and no job
    exists, while a file of exactly 50 MB starts a job.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/advanced-prompt-optimization-quotas.html
    """
    bedrock = ctx.client("bedrock")
    s3 = ctx.client("s3")
    model_id = _text_model(bedrock)

    bucket = ctx.unique_name("sim2real-apo-size-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key="over/input.jsonl", Body=_padded_input(_LIMIT_BYTES + 1))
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
    assert (code, message) == (
        "ValidationException",
        "Input file size exceeds the maximum allowed size of 50 MB.",
    ), (
        f"an input of {_LIMIT_BYTES + 1} bytes was refused with {code!r}: {message!r}"
    )

    s3.put_object(Bucket=bucket, Key="at/input.jsonl", Body=_padded_input(_LIMIT_BYTES))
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
