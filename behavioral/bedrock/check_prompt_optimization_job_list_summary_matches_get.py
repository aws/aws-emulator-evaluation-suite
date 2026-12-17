"""prompt-optimization-job-list-summary-matches-get."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prompt-optimization-job-list-summary-matches-get"
GROUP = "list-get-agreement"
SERVICES = ["bedrock"]

_TARGET_MODEL = "amazon.nova-micro-v1:0"
_SETTLED = ("Completed", "Failed", "PartiallyCompleted", "Stopped")
_SUMMARY_FIELDS = ("creationTime", "jobArn", "jobName", "jobStatus", "lastModifiedTime")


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
            pid = prof["inferenceProfileId"]
            if routed == {model_id} and not pid.startswith("global."):
                found.append(prof["inferenceProfileArn"])
        if not page.get("nextToken"):
            break
        kwargs["nextToken"] = page["nextToken"]
    assert len(found) == 1, f"expected one geographic profile for {model_id!r}, found {len(found)}"
    return found[0]


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-apo-list-").lower()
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
    return name


def _write_templates(ctx, bucket: str, key: str) -> None:
    record = {
        "version": "bedrock-2026-05-14",
        "templateId": "weather-reply",
        "promptTemplate": "Answer in one short sentence: what is the weather like in {{city}}?",
        "evaluationSamples": [{"inputVariables": [{"city": "a coastal town in spring"}]}],
    }
    ctx.client("s3").put_object(Bucket=bucket, Key=key, Body=json.dumps(record).encode())


def _job(bedrock, arn: str) -> dict:
    return bedrock.get_advanced_prompt_optimization_job(jobIdentifier=arn)


def _settle(bedrock, arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = _job(bedrock, arn)
        if got["jobStatus"] in _SETTLED:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {got['jobStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _retire(bedrock, arn: str, budget_s: float = 600.0) -> None:
    """Stop the job if it still runs, wait for a settled status, delete it and wait until gone."""
    if _job(bedrock, arn)["jobStatus"] == "InProgress":
        bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=arn)
    _settle(bedrock, arn, budget_s)
    errors = bedrock.batch_delete_advanced_prompt_optimization_job(jobIdentifiers=[arn])["errors"]
    if errors:
        raise RuntimeError(f"BatchDeleteAdvancedPromptOptimizationJob refused: {errors!r}")
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            _job(bedrock, arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise RuntimeError(f"job still readable {budget_s:.0f}s after its delete")


def _summary(bedrock, arn: str) -> list[dict]:
    hits = []
    kwargs = {"maxResults": 50}
    while True:
        page = bedrock.list_advanced_prompt_optimization_jobs(**kwargs)
        hits.extend(s for s in page["jobSummaries"] if s["jobArn"] == arn)
        if not page.get("nextToken"):
            return hits
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A settled prompt optimization job's ListAdvancedPromptOptimizationJobs summary carries
    the same arn, name, status, creationTime and lastModifiedTime as GetAdvancedPromptOptimizationJob.
    """
    bedrock = ctx.client("bedrock")
    target = _profile_for(bedrock, _TARGET_MODEL)
    bucket = _bucket(ctx)
    _write_templates(ctx, bucket, "templates/input.jsonl")
    name = ctx.unique_name("sim2real-apo-list-")

    arn = bedrock.create_advanced_prompt_optimization_job(
        jobName=name,
        inputConfig={"s3Uri": f"s3://{bucket}/templates/input.jsonl"},
        outputConfig={"s3Uri": f"s3://{bucket}/results/"},
        modelConfigurations=[{"modelId": target}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["jobArn"]
    ctx.on_cleanup(_teardown(lambda: _retire(bedrock, arn), "ResourceNotFoundException"))

    # Stop at once: the claim is about the listing, so the job does no optimization work.
    if _job(bedrock, arn)["jobStatus"] == "InProgress":
        bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=arn)
    detail = _settle(bedrock, arn, 600.0)
    assert detail["jobName"] == name, f"GetAdvancedPromptOptimizationJob named it {detail['jobName']!r}"
    assert detail["jobArn"] == arn, "GetAdvancedPromptOptimizationJob returned a different jobArn"

    # A settled job no longer changes, so a summary that disagrees with it is not lag.
    deadline = time.monotonic() + 60.0
    while True:
        hits = _summary(bedrock, arn)
        if len(hits) == 1 and all(hits[0].get(f) == detail.get(f) for f in _SUMMARY_FIELDS):
            break
        if time.monotonic() > deadline:
            assert len(hits) == 1, f"the job appeared {len(hits)} time(s) in the listing"
            diff = {
                f: (hits[0].get(f), detail.get(f))
                for f in _SUMMARY_FIELDS
                if hits[0].get(f) != detail.get(f)
            }
            raise AssertionError(f"list summary vs get, (list, get) per field: {diff!r}")
        time.sleep(2)

    summary = hits[0]
    assert summary["jobStatus"] in _SETTLED, f"listed status {summary['jobStatus']!r} is not settled"
    assert summary["lastModifiedTime"] >= summary["creationTime"], (
        f"lastModifiedTime {summary['lastModifiedTime']!r} precedes creationTime "
        f"{summary['creationTime']!r}"
    )
    again = _job(bedrock, arn)
    assert {f: again.get(f) for f in _SUMMARY_FIELDS} == {f: detail.get(f) for f in _SUMMARY_FIELDS}, (
        f"a settled job changed between reads: {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
