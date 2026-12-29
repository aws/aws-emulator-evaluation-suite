"""second-stop-of-stopping-prompt-optimization-job-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-stop-of-stopping-prompt-optimization-job-rejected"
GROUP = "state-machine"
SERVICES = ["bedrock"]

_MODEL = "amazon.nova-lite-v1:0"
_TERMINAL = frozenset({"Completed", "PartiallyCompleted", "Failed", "Stopped"})


def _refused(call) -> tuple[str, str]:
    """Code and message of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused, it answered {reply!r}")


def _not_stoppable(arn: str, status: str) -> str:
    return f"Job {arn} cannot be stopped because it is in {status} status"


def _job_status(bedrock, arn: str) -> str:
    return bedrock.get_advanced_prompt_optimization_job(jobIdentifier=arn)["jobStatus"]


def _until_terminal(ctx, bedrock, arn: str, cap_s: float) -> str:
    """Read the job until its status is terminal, within the time the run has left."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    deadline = time.monotonic() + cap
    status = _job_status(bedrock, arn)
    while status not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"the optimization job was still {status!r} at the end of the wait")
        time.sleep(2.0)
        status = _job_status(bedrock, arn)
    return status


def _own_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-apo-twostop-").lower()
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


def _end_job(ctx, bedrock, arn: str) -> None:
    """Stop the job if it still runs, wait for a terminal status, then delete it."""
    try:
        if _job_status(bedrock, arn) not in _TERMINAL:
            bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=arn)
        _until_terminal(ctx, bedrock, arn, 300.0)
        reply = bedrock.batch_delete_advanced_prompt_optimization_job(jobIdentifiers=[arn])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if reply["errors"]:
        raise AssertionError(f"deleting the optimization job reported {reply['errors']!r}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stop of a running prompt optimization job is accepted; a repeated stop is refused naming
    the status the stopped job holds, Stopping or Stopped, and the job still ends Stopped.
    """
    bedrock = ctx.client("bedrock")
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)
    lines = "\n".join(
        json.dumps({
            "version": "bedrock-2026-05-14",
            "templateId": f"recipe-{n}",
            "promptTemplate": f"Suggest a short title for recipe {n} using {{{{ingredient}}}}.",
            "evaluationSamples": [{"inputVariables": [{"ingredient": f"basil-{n}"}]}],
        })
        for n in range(2)
    )
    s3.put_object(Bucket=bucket, Key="templates/in.jsonl", Body=lines.encode())
    model_arn = bedrock.get_foundation_model(modelIdentifier=_MODEL)["modelDetails"]["modelArn"]
    arn = bedrock.create_advanced_prompt_optimization_job(
        jobName=ctx.unique_name("sim2real-apo-twostop-"),
        inputConfig={"s3Uri": f"s3://{bucket}/templates/in.jsonl"},
        outputConfig={"s3Uri": f"s3://{bucket}/optimized/"},
        modelConfigurations=[{"modelId": model_arn}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["jobArn"]
    ctx.on_cleanup(lambda a=arn: _end_job(ctx, bedrock, a))

    first = bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=arn)
    assert first["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"stopping the running job answered {first['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    before = _job_status(bedrock, arn)
    code, message = _refused(lambda: bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=arn))
    after = _job_status(bedrock, arn)
    # The refusal names the status the job held when it arrived: the one read before or after.
    held = after if message == _not_stoppable(arn, after) else before
    assert held in {"Stopping", "Stopped"}, (
        f"after an accepted stop the job read {before!r} then {after!r}, not Stopping or Stopped"
    )
    assert (code, message) == ("ValidationException", _not_stoppable(arn, held)), (
        f"the repeated stop gave {code!r} {message!r}; the job read {before!r} then {after!r}"
    )

    final = _until_terminal(ctx, bedrock, arn, 600.0)
    assert final == "Stopped", f"after the refused stop the job ended {final!r}, not Stopped"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
