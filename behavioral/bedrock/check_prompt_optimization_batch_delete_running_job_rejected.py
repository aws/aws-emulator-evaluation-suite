"""prompt-optimization-batch-delete-running-job-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prompt-optimization-batch-delete-running-job-rejected"
GROUP = "batch-partial-failure"
SERVICES = ["bedrock"]

_TARGET_MODEL = "amazon.nova-micro-v1:0"
_SETTLED = ("Completed", "Failed", "PartiallyCompleted", "Stopped")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _profile_for(bedrock, model_id: str) -> str:
    """The system-defined geographic inference profile that routes only to ``model_id``."""
    found = []
    kwargs = {"typeEquals": "SYSTEM_DEFINED"}
    while True:
        page = bedrock.list_inference_profiles(**kwargs)
        for prof in page["inferenceProfileSummaries"]:
            routed = {m["modelArn"].rsplit("/", 1)[-1] for m in prof["models"]}
            if routed == {model_id} and not prof["inferenceProfileId"].startswith("global."):
                found.append(prof["inferenceProfileArn"])
        if not page.get("nextToken"):
            break
        kwargs["nextToken"] = page["nextToken"]
    assert len(found) == 1, f"expected one geographic profile for {model_id!r}, found {len(found)}"
    return found[0]


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-apo-bdel-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def empty_and_delete() -> None:
        listed = s3.list_objects_v2(Bucket=name)
        while True:
            keys = [{"Key": o["Key"]} for o in listed.get("Contents", [])]
            if keys:
                left = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
                if left:
                    raise RuntimeError(f"{len(left)} object(s) not deleted: {left[:2]!r}")
            if not listed.get("IsTruncated"):
                break
            listed = s3.list_objects_v2(Bucket=name, ContinuationToken=listed["NextContinuationToken"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    record = {
        "version": "bedrock-2026-05-14",
        "templateId": "greeting",
        "promptTemplate": "Write a two-word greeting for {{person}}.",
        "evaluationSamples": [{"inputVariables": [{"person": "a new neighbour"}]}],
    }
    s3.put_object(Bucket=name, Key="in/templates.jsonl", Body=json.dumps(record).encode())
    return name


def _job(bedrock, arn: str) -> dict:
    return bedrock.get_advanced_prompt_optimization_job(jobIdentifier=arn)


def _settle(bedrock, arn: str, budget_s: float = 600.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = _job(bedrock, arn)
        if got["jobStatus"] in _SETTLED:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {got['jobStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _gone(bedrock, arn: str, budget_s: float = 300.0) -> tuple[str, str]:
    """Poll Get until the deleted job answers not-found; returns that (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = _job(bedrock, arn)["jobStatus"]
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], err.get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted job still readable as {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _retire(bedrock, arn: str) -> None:
    """Stop the job if it still runs, wait for a settled status, delete it and wait until gone."""
    if _job(bedrock, arn)["jobStatus"] == "InProgress":
        bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=arn)
    _settle(bedrock, arn)
    errors = bedrock.batch_delete_advanced_prompt_optimization_job(jobIdentifiers=[arn])["errors"]
    if errors:
        raise RuntimeError(f"BatchDeleteAdvancedPromptOptimizationJob refused: {errors!r}")
    code, _ = _gone(bedrock, arn)
    if code != "ResourceNotFoundException":
        raise RuntimeError(f"deleted job read back as {code!r}")


def _start(ctx, bedrock, bucket: str, target: str, label: str) -> str:
    arn = bedrock.create_advanced_prompt_optimization_job(
        jobName=ctx.unique_name(f"sim2real-apo-{label}-"),
        inputConfig={"s3Uri": f"s3://{bucket}/in/templates.jsonl"},
        outputConfig={"s3Uri": f"s3://{bucket}/out-{label}/"},
        modelConfigurations=[{"modelId": target}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["jobArn"]
    ctx.on_cleanup(_teardown(lambda: _retire(bedrock, arn), "ResourceNotFoundException"))
    return arn


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BatchDeleteAdvancedPromptOptimizationJob refuses an InProgress job in errors[] while it
    deletes a settled job in the same request; the running job survives and deletes once stopped.
    """
    bedrock = ctx.client("bedrock")
    target = _profile_for(bedrock, _TARGET_MODEL)
    bucket = _bucket(ctx)

    settled = _start(ctx, bedrock, bucket, target, "settled")
    bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=settled)
    _settle(bedrock, settled)

    running = _start(ctx, bedrock, bucket, target, "running")
    status = _job(bedrock, running)["jobStatus"]
    assert status == "InProgress", f"a just-created job reads as {status!r}, not InProgress"

    answer = bedrock.batch_delete_advanced_prompt_optimization_job(
        jobIdentifiers=[settled, running]
    )
    deleted = [i["jobIdentifier"] for i in answer["advancedPromptOptimizationJobs"]]
    assert deleted == [settled], f"the batch reported deleted {deleted!r}, expected only the settled job"
    refused = [(e["jobIdentifier"], e["code"]) for e in answer["errors"]]
    # The per-entry code is the HTTP status as a string, not an exception name.
    assert refused == [(running, "400")], f"errors[] was {refused!r}"
    why = answer["errors"][0].get("message", "")
    assert why.startswith("The job cannot be deleted because it is in InProgress status.") and (
        why.endswith("status can be deleted.")
    ), f"the refusal message does not name the InProgress status: {why!r}"

    # The settled entry really went; the refused one is untouched and still running.
    code, message = _gone(bedrock, settled)
    assert code == "ResourceNotFoundException", f"the deleted job read back as {code!r}"
    assert message.startswith("Cannot find advanced prompt optimization job ") and (
        message.endswith(".")
    ), f"the not-found message for the deleted job was {message!r}"
    status = _job(bedrock, running)["jobStatus"]
    assert status == "InProgress", f"the refused job reads as {status!r} after the batch"

    # Restore: once stopped and settled, the identical single-entry delete succeeds.
    bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=running)
    _settle(bedrock, running)
    again = bedrock.batch_delete_advanced_prompt_optimization_job(jobIdentifiers=[running])
    assert again["errors"] == [], f"deleting the stopped job still failed: {again['errors']!r}"
    assert [i["jobIdentifier"] for i in again["advancedPromptOptimizationJobs"]] == [running], (
        f"the retried delete reported {again['advancedPromptOptimizationJobs']!r}"
    )
    code, message = _gone(bedrock, running)
    assert code == "ResourceNotFoundException", f"the stopped job read back as {code!r}"
    assert message.startswith("Cannot find advanced prompt optimization job ") and (
        message.endswith(".")
    ), f"the not-found message for the stopped job was {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
