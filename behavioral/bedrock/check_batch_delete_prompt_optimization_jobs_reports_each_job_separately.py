"""batch-delete-prompt-optimization-jobs-reports-each-job-separately."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-prompt-optimization-jobs-reports-each-job-separately"
GROUP = "batch"
SERVICES = ["bedrock"]

_TERMINAL = ("Completed", "Failed", "PartiallyCompleted", "Stopped")
_MODEL_ORDER = ("amazon.nova-micro-v1:0", "amazon.nova-lite-v1:0")
# Twelve characters of the job-id alphabet that no create returns: a job id this check never made.
_UNKNOWN_ID = "zz0000000000"


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done`` holds; raise naming the last read when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {last!r}")
        time.sleep(2.0)


def _model_arn(bedrock) -> str:
    summaries = bedrock.list_foundation_models(
        byOutputModality="TEXT", byInferenceType="ON_DEMAND")["modelSummaries"]
    active = {m["modelId"]: m["modelArn"] for m in summaries
              if m.get("modelLifecycle", {}).get("status") == "ACTIVE"}
    for model_id in _MODEL_ORDER:
        if model_id in active:
            return active[model_id]
    raise AssertionError(f"none of {_MODEL_ORDER!r} is an ACTIVE on-demand text model here")


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-apobatch-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _empty_and_delete() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise RuntimeError(f"{len(errors)} object(s) not deleted: {errors[:2]!r}")
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_empty_and_delete)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _settle_and_delete(bedrock, job_arn: str) -> None:
    """Stop the job if it still runs, wait for a terminal state, then delete it."""
    def read():
        try:
            return bedrock.get_advanced_prompt_optimization_job(jobIdentifier=job_arn)["jobStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "gone"
            raise
    status = read()
    if status == "gone":
        return
    if status == "InProgress":
        bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=job_arn)
    status = _poll(read, lambda s: s in _TERMINAL + ("Deleting", "gone"), 45.0, "terminal job")
    if status in _TERMINAL:
        bedrock.batch_delete_advanced_prompt_optimization_job(jobIdentifiers=[job_arn])


@tags("axis:happy-path", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A batch delete naming one finished job and one id never created deletes the real job and
    reports the unknown id in errors, so one bad identifier does not fail the whole batch.
    """
    bedrock = ctx.client("bedrock")
    s3 = ctx.client("s3")
    bucket = _bucket(ctx)
    rows = [
        {"version": "bedrock-2026-05-14", "templateId": f"greeting-{n}",
         "promptTemplate": "Write a one-line greeting for {{guest}}.",
         "evaluationSamples": [{"inputVariables": [{"guest": f"visitor number {n}"}]}]}
        for n in range(3)
    ]
    s3.put_object(Bucket=bucket, Key="in/templates.jsonl",
                  Body="\n".join(json.dumps(r) for r in rows).encode())

    job_arn = bedrock.create_advanced_prompt_optimization_job(
        jobName=ctx.unique_name("sim2real-apobatch-"),
        inputConfig={"s3Uri": f"s3://{bucket}/in/templates.jsonl"},
        outputConfig={"s3Uri": f"s3://{bucket}/out/"},
        modelConfigurations=[{"modelId": _model_arn(bedrock)}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["jobArn"]
    ctx.on_cleanup(lambda arn=job_arn: _settle_and_delete(bedrock, arn))
    arn_prefix = f"arn:aws:bedrock:{ctx.region}:{ctx.account}:advanced-prompt-optimization-job/"
    assert re.fullmatch(re.escape(arn_prefix) + r"[a-z0-9]{12}", job_arn), (
        f"jobArn has the form {job_arn.replace(ctx.account, '<account>')!r}, expected the "
        "caller's advanced-prompt-optimization-job ARN ending in a 12-character id"
    )

    def status():
        return bedrock.get_advanced_prompt_optimization_job(jobIdentifier=job_arn)["jobStatus"]

    if status() == "InProgress":
        bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=job_arn)
    settled = _poll(status, lambda s: s in _TERMINAL, 600.0, "a terminal job state")

    result = bedrock.batch_delete_advanced_prompt_optimization_job(
        jobIdentifiers=[job_arn, _UNKNOWN_ID])
    deleted = [(j["jobIdentifier"] == job_arn, j["jobStatus"])
               for j in result["advancedPromptOptimizationJobs"]]
    assert deleted == [(True, "Deleting")], (
        f"deleted items (identifier is the job's ARN, status) were {deleted!r}; the {settled} job "
        "should be the one item, in Deleting"
    )
    # The error entry names the unknown id as an ARN in the caller's own account and Region.
    unknown_arn = f"{arn_prefix}{_UNKNOWN_ID}"
    tail = f":advanced-prompt-optimization-job/{_UNKNOWN_ID}"
    errors = [(e["jobIdentifier"] == unknown_arn, e["code"],
               str(e.get("message")).startswith("Job not found: arn:aws:bedrock:")
               and str(e.get("message")).endswith(tail))
              for e in result["errors"]]
    assert errors == [(True, "404", True)], (
        "errors (identifier is the unknown id's ARN, code, message 'Job not found: <its ARN>') "
        f"were {errors!r}"
    )

    def gone():
        try:
            return status()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    final = _poll(gone, lambda s: s not in ("Deleting", settled), 300.0, "the deleted job gone")
    # The message names the job by its ARN; grade the fixed wording and the ARN's shape.
    code, (wording, _, named) = final[0], str(final[1]).rpartition(" ")
    assert (code, wording) == ("ResourceNotFoundException",
                               "Cannot find advanced prompt optimization job"), (
        f"GetAdvancedPromptOptimizationJob on the deleted job answered {final!r}"
    )
    assert re.fullmatch(re.escape(arn_prefix) + r"[a-z0-9]{12}\.", named), (
        f"the not-found message names {named.replace(ctx.account, '<account>')!r}, expected "
        "an advanced-prompt-optimization-job ARN and a closing period"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
