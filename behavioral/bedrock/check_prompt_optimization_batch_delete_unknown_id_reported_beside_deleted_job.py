"""prompt-optimization-batch-delete-unknown-id-reported-beside-deleted-job."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prompt-optimization-batch-delete-unknown-id-reported-beside-deleted-job"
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
    name = ctx.unique_name("sim2real-apo-bunk-").lower()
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


def _times_listed(bedrock, arn: str) -> int:
    count = 0
    kwargs = {"maxResults": 50}
    while True:
        page = bedrock.list_advanced_prompt_optimization_jobs(**kwargs)
        count += sum(1 for s in page["jobSummaries"] if s["jobArn"] == arn)
        if not page.get("nextToken"):
            return count
        kwargs["nextToken"] = page["nextToken"]


def _listed_until(bedrock, arn: str, present: bool, budget_s: float = 120.0) -> int:
    """List until the job is (or is no longer) listed, or the budget ends; returns the last count."""
    deadline = time.monotonic() + budget_s
    while True:
        count = _times_listed(bedrock, arn)
        if (count > 0) == present or time.monotonic() > deadline:
            return count
        time.sleep(2)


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BatchDeleteAdvancedPromptOptimizationJob reports an id it never issued in errors[] while it
    deletes a settled job beside it; the deleted job then reads not-found and leaves the listing.
    """
    bedrock = ctx.client("bedrock")
    target = _profile_for(bedrock, _TARGET_MODEL)
    bucket = _bucket(ctx)

    job = _start(ctx, bedrock, bucket, target, "kept")
    bedrock.stop_advanced_prompt_optimization_job(jobIdentifier=job)
    _settle(bedrock, job)
    job_id = job.rsplit("/", 1)[-1]
    # A well-formed id no create returned: 12 lowercase hex characters from this run's own name.
    unknown = hashlib.sha256(ctx.unique_name("sim2real-apo-none-").encode()).hexdigest()[:12]
    assert unknown != job_id, "the made-up id collided with the real job's id"

    # Positive control: the settled job shows in the listing before it is deleted.
    assert _listed_until(bedrock, job, present=True) == 1, "the settled job never appeared in the listing"

    answer = bedrock.batch_delete_advanced_prompt_optimization_job(jobIdentifiers=[unknown, job])
    deleted = [i["jobIdentifier"] for i in answer["advancedPromptOptimizationJobs"]]
    assert deleted == [job], f"the batch reported deleted {deleted!r}, expected only the real job"
    refused = [(e["jobIdentifier"], e["code"]) for e in answer["errors"]]
    # The bare id comes back expanded to the job ARN form of this account and Region.
    unknown_arn = f"{job.rsplit('/', 1)[0]}/{unknown}"
    assert refused == [(unknown_arn, "404")], f"errors[] was {refused!r}"
    why = answer["errors"][0].get("message", "")
    assert why.startswith("Job not found: ") and why.endswith(unknown), (
        f"the per-entry message does not name the unknown id: {why!r}"
    )

    code, message = _gone(bedrock, job)
    assert code == "ResourceNotFoundException", f"the deleted job read back as {code!r}"
    assert message.startswith("Cannot find advanced prompt optimization job ") and (
        message.endswith(f"{job_id}.")
    ), f"the not-found message for the deleted job was {message!r}"
    left = _listed_until(bedrock, job, present=False)
    assert left == 0, f"the deleted job is still listed {left} time(s)"

    # A second delete of the now-gone job is reported per entry, not raised.
    second = bedrock.batch_delete_advanced_prompt_optimization_job(jobIdentifiers=[job])
    assert second["advancedPromptOptimizationJobs"] == [], f"deleted twice: {second!r}"
    again = [(e["jobIdentifier"], e["code"]) for e in second["errors"]]
    assert again == [(job, "404")], f"errors[] for the gone job was {again!r}"
    why = second["errors"][0].get("message", "")
    assert why.startswith("Job not found: ") and why.endswith(job_id), (
        f"the per-entry message does not name the gone job: {why!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
