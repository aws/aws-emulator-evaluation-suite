"""stop-already-stopped-prompt-optimization-job-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-already-stopped-prompt-optimization-job-rejected"
GROUP = "state-machine"
SERVICES = ["bedrock"]

_MODEL = "amazon.nova-lite-v1:0"
_DONE = frozenset({"Completed", "PartiallyCompleted", "Failed", "Stopped"})


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _status(bedrock, job_arn: str) -> str:
    return bedrock.get_advanced_prompt_optimization_job(jobIdentifier=job_arn)["jobStatus"]


def _wait_done(ctx, bedrock, job_arn: str, cap_s: float) -> str:
    """Poll the job until it reaches a terminal status, bounded by the run's remaining time."""
    deadline = time.monotonic() + max(5.0, min(cap_s, (ctx.time_left() or 900.0) - 20.0))
    seen = _status(bedrock, job_arn)
    while seen not in _DONE:
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {seen!r} when the wait ran out")
        time.sleep(2.0)
        seen = _status(bedrock, job_arn)
    return seen


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-apo-stop-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _empty_and_delete() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=obj["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_empty_and_delete)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _retire_job(ctx, bedrock, job_arn: str) -> None:
    """Stop the job if it still runs, wait for a terminal status, then delete it."""
    try:
        if _status(bedrock, job_arn) not in _DONE:
            bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=job_arn)
        _wait_done(ctx, bedrock, job_arn, 300.0)
        answer = bedrock.batch_delete_advanced_prompt_optimization_job(jobIdentifiers=[job_arn])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if answer["errors"]:
        raise AssertionError(f"deleting the job reported {answer['errors']!r}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Stopping an in-progress prompt optimization job succeeds and ends it Stopped; a second
    stop of the Stopped job is refused with its own code and message and leaves it Stopped.
    """
    bedrock = ctx.client("bedrock")
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    records = "\n".join(
        json.dumps({
            "version": "bedrock-2026-05-14",
            "templateId": f"greeting-{n}",
            "promptTemplate": f"Write a one-line greeting for visitor {n} named {{{{name}}}}.",
            "evaluationSamples": [{"inputVariables": [{"name": f"Visitor{n}"}]}],
        })
        for n in range(3)
    )
    s3.put_object(Bucket=bucket, Key="prompts/in.jsonl", Body=records.encode())

    model_arn = bedrock.get_foundation_model(modelIdentifier=_MODEL)["modelDetails"]["modelArn"]
    created = bedrock.create_advanced_prompt_optimization_job(
        jobName=ctx.unique_name("sim2real-apo-stop-"),
        inputConfig={"s3Uri": f"s3://{bucket}/prompts/in.jsonl"},
        outputConfig={"s3Uri": f"s3://{bucket}/results/"},
        modelConfigurations=[{"modelId": model_arn}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    job_arn = created["jobArn"]
    ctx.on_cleanup(lambda arn=job_arn: _retire_job(ctx, bedrock, arn))

    first = bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=job_arn)
    assert first["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"stopping the running job answered {first['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    ended = _wait_done(ctx, bedrock, job_arn, 600.0)
    assert ended == "Stopped", f"the stopped job ended {ended!r}, not Stopped"

    code, message = _refusal(
        lambda: bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=job_arn)
    )
    assert code == "ValidationException", f"stopping the Stopped job gave code {code!r}"
    job_id = job_arn.rsplit("/", 1)[-1]
    suffix = " cannot be stopped because it is in Stopped status"
    assert message.startswith("Job ") and message.endswith(suffix), (
        f"stopping the Stopped job gave message {message!r}, not 'Job <arn>{suffix}'"
    )
    assert job_id in message[len("Job ") : -len(suffix)], (
        f"the refusal {message!r} does not name the stopped job's id"
    )

    after = _status(bedrock, job_arn)
    assert after == "Stopped", f"after the refused stop the job reads {after!r}, not Stopped"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
