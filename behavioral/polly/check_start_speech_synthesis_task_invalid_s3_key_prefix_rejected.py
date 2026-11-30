"""start-speech-synthesis-task-invalid-s3-key-prefix-rejected."""
from __future__ import annotations

import time
from urllib.parse import unquote, urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-speech-synthesis-task-invalid-s3-key-prefix-rejected"
GROUP = "validation"
SERVICES = ["polly", "s3"]

# '#' lies outside the documented OutputS3KeyPrefix character set; '-' lies inside it.
REFUSED_PREFIX = "narration#drafts/"
LEGAL_PREFIX = "narration-drafts/"
PREFIX_PATTERN = r"^[0-9a-zA-Z\/\!\-_\.\*\'\(\):;\$@=+\,\?&]{0,800}$"


def _refused_start(ctx, polly, **request) -> tuple[str, str]:
    """The (code, message) a StartSpeechSynthesisTask is refused with.

    An accepted request raises instead, after registering a wait for the task it started.
    """
    try:
        accepted = polly.start_speech_synthesis_task(**request)["SynthesisTask"]
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    ctx.on_cleanup(lambda tid=accepted["TaskId"]: _settle(polly, tid))
    raise AssertionError(f"the request was expected to be refused but was accepted: {accepted!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _keys(s3, bucket: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


def _empty_and_delete(s3, bucket: str) -> None:
    for key in _keys(s3, bucket):
        s3.delete_object(Bucket=bucket, Key=key)
    s3.delete_bucket(Bucket=bucket)


def _settle(polly, task_id: str, budget_s: float = 240.0) -> dict:
    """Poll the task until it reaches completed or failed; raise if it does not in time."""
    deadline = time.monotonic() + budget_s
    while True:
        task = polly.get_speech_synthesis_task(TaskId=task_id)["SynthesisTask"]
        if task["TaskStatus"] in ("completed", "failed"):
            return task
        if time.monotonic() > deadline:
            raise AssertionError(f"task still {task['TaskStatus']!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A key prefix with a character outside its documented set is refused by pattern validation and
    writes nothing; the same task with a legal prefix stores its audio at <prefix>.<task id>.mp3.

    Reference: https://docs.aws.amazon.com/polly/latest/APIReference/API_StartSpeechSynthesisTask.html
    """
    polly = ctx.client("polly")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-pollykey-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    request = {
        "Engine": "standard",
        "OutputFormat": "mp3",
        "OutputS3BucketName": bucket,
        "Text": "A short note read aloud into the archive.",
        "VoiceId": "Matthew",
    }

    got = _refused_start(ctx, polly, OutputS3KeyPrefix=REFUSED_PREFIX, **request)
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{REFUSED_PREFIX}' at 'outputS3KeyPrefix' failed to "
        f"satisfy constraint: Member must satisfy regular expression pattern: {PREFIX_PATTERN}",
    ), (
        f"key prefix {REFUSED_PREFIX!r} answered {got!r}"
    )

    leaked = _keys(s3, bucket)
    assert leaked == [], f"the refused task still wrote objects to the bucket: {leaked!r}"

    task = polly.start_speech_synthesis_task(OutputS3KeyPrefix=LEGAL_PREFIX, **request)[
        "SynthesisTask"
    ]
    task_id = task["TaskId"]
    # The bucket is deleted only once the task has stopped writing to it.
    ctx.on_cleanup(lambda: _settle(polly, task_id))

    final = _settle(polly, task_id)
    assert final["TaskStatus"] == "completed", (
        f"the task ended {final['TaskStatus']!r}: {final.get('TaskStatusReason')!r}"
    )

    expected_key = f"{LEGAL_PREFIX}.{task_id}.mp3"
    written = _keys(s3, bucket)
    assert written == [expected_key], f"the task wrote {written!r}, expected [{expected_key!r}]"

    uri_path = unquote(urlparse(final["OutputUri"]).path)
    assert uri_path.endswith(f"/{bucket}/{expected_key}"), (
        f"OutputUri path {uri_path!r} does not name {bucket}/{expected_key}"
    )

    head = s3.head_object(Bucket=bucket, Key=expected_key)
    assert head["ContentLength"] > 0, f"the stored audio is empty: {head['ContentLength']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
