"""create-prompt-optimization-job-client-token-replay-returns-same-job-arn."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-prompt-optimization-job-client-token-replay-returns-same-job-arn"
GROUP = "idempotency"
SERVICES = ["bedrock"]

_TERMINAL = ("Completed", "Failed", "PartiallyCompleted", "Stopped")
_MODEL_ORDER = ("amazon.nova-micro-v1:0", "amazon.nova-lite-v1:0")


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


def _pick_model(bedrock) -> str:
    listed = bedrock.list_foundation_models(
        byOutputModality="TEXT", byInferenceType="ON_DEMAND")["modelSummaries"]
    usable = {m["modelId"]: m["modelArn"] for m in listed
              if m.get("modelLifecycle", {}).get("status") == "ACTIVE"}
    picked = [usable[i] for i in _MODEL_ORDER if i in usable]
    assert picked, f"no model of {_MODEL_ORDER!r} is ACTIVE for on-demand text here"
    return picked[0]


def _scratch_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-apotoken-").lower()
    config = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **config)

    def _drop() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_drop)
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _finish(bedrock, job_arn: str) -> None:
    """Stop a running job, wait until it is terminal, then delete it; a job already gone is done."""
    def state():
        try:
            return bedrock.get_advanced_prompt_optimization_job(jobIdentifier=job_arn)["jobStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "absent"
            raise
    if state() == "InProgress":
        bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=job_arn)
    if _poll(state, lambda s: s in _TERMINAL + ("Deleting", "absent"), 600.0,
             "terminal state") in _TERMINAL:
        out = bedrock.batch_delete_advanced_prompt_optimization_job(jobIdentifiers=[job_arn])
        if out["errors"]:
            raise RuntimeError(f"job delete reported {out['errors']!r}")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replaying CreateAdvancedPromptOptimizationJob with the same clientToken returns the same
    jobArn and starts no second job, while the same request under a fresh clientToken is refused
    because the job name is taken; the ARN resolves through its bare job id.
    """
    bedrock = ctx.client("bedrock")
    s3 = ctx.client("s3")
    bucket = _scratch_bucket(ctx)
    lines = [json.dumps({
        "version": "bedrock-2026-05-14", "templateId": f"caption-{k}",
        "promptTemplate": "Give a short caption for a photo of {{subject}}.",
        "evaluationSamples": [{"inputVariables": [{"subject": f"a red bicycle, shot {k}"}]}],
    }) for k in range(3)]
    s3.put_object(Bucket=bucket, Key="prompts/set.jsonl", Body="\n".join(lines).encode())

    name = ctx.unique_name("sim2real-apotoken-")
    request = {
        "jobName": name,
        "clientToken": str(uuid.uuid4()),
        "inputConfig": {"s3Uri": f"s3://{bucket}/prompts/set.jsonl"},
        "outputConfig": {"s3Uri": f"s3://{bucket}/results/"},
        "modelConfigurations": [{"modelId": _pick_model(bedrock)}],
        "tags": [{"key": "sim2real", "value": CHECK}],
    }
    first = bedrock.create_advanced_prompt_optimization_job(**request)["jobArn"]
    ctx.on_cleanup(lambda arn=first: _finish(bedrock, arn))
    replay = bedrock.create_advanced_prompt_optimization_job(**request)["jobArn"]
    if replay != first:
        ctx.on_cleanup(lambda arn=replay: _finish(bedrock, arn))
    assert replay == first, "a replay with the same clientToken returned a different jobArn"

    # Control: only the token makes a repeat a replay; a fresh token is a new create of a taken name.
    try:
        other = bedrock.create_advanced_prompt_optimization_job(
            **dict(request, clientToken=str(uuid.uuid4())))["jobArn"]
    except ClientError as exc:
        fresh = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        if other != first:
            ctx.on_cleanup(lambda arn=other: _finish(bedrock, arn))
        fresh = ("accepted", "the same jobArn" if other == first else "another jobArn")
    code, message = fresh[0], str(fresh[1])
    assert (code == "ConflictException" and message.startswith("Job with name '")
            and message.endswith("' already exists")), (
        f"the same request under a fresh clientToken answered {fresh!r}"
    )

    # Stop now if it still runs: the claim is about the create, and a stopped job deletes in cleanup.
    if bedrock.get_advanced_prompt_optimization_job(jobIdentifier=first)["jobStatus"] == "InProgress":
        bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=first)

    prefix = f"arn:aws:bedrock:{ctx.region}:{ctx.account}:advanced-prompt-optimization-job/"
    job_id = first[len(prefix):]
    assert re.fullmatch(re.escape(prefix) + r"[a-z0-9]{12}", first), (
        f"jobArn has the form {first.replace(ctx.account, '<account>')!r}, expected the "
        "account's advanced-prompt-optimization-job ARN with a 12-character id"
    )
    by_id = bedrock.get_advanced_prompt_optimization_job(jobIdentifier=job_id)
    assert (by_id["jobArn"] == first, by_id["jobName"]) == (True, name), (
        f"reading the bare job id returned jobName {by_id['jobName']!r} and "
        f"{'the same' if by_id['jobArn'] == first else 'another'} jobArn"
    )

    def listed():
        pages = bedrock.get_paginator("list_advanced_prompt_optimization_jobs").paginate()
        return [s["jobArn"] for page in pages for s in page["jobSummaries"]
                if s["jobName"] == name]

    # A listing may lag the create; wait until the job appears, then count it.
    named = _poll(listed, bool, 60.0, "the job in ListAdvancedPromptOptimizationJobs")
    assert named == [first], f"{len(named)} job(s) listed under the one name the check used"

    _poll(lambda: bedrock.get_advanced_prompt_optimization_job(jobIdentifier=first)["jobStatus"],
          lambda s: s in _TERMINAL, 600.0, "a terminal state after the stop")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
