"""start-speech-synthesis-task-malformed-ssml-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-speech-synthesis-task-malformed-ssml-rejected"
GROUP = "ssml-validation"
SERVICES = ["polly"]

_BROKEN_SSML = "<speak>The closing speak tag of this document never arrives"
_VALID_SSML = (
    '<speak>The closing speak tag of this document <break time="200ms"/> arrives.</speak>'
)


def _refusal(ctx, polly, call):
    """(code, message) of the ClientError ``call`` raises.

    A task Polly accepts instead is awaited in cleanup, so its bucket outlives it, and then fails.
    """
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    stray = answer.get("SynthesisTask", {}).get("TaskId")
    if stray:
        ctx.on_cleanup(lambda t=stray: _settled(polly, t, 240))
    accepted = answer.get("SynthesisTask")
    raise AssertionError(f"Polly accepted a task it should have refused: {accepted!r}")


def _own_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-polly-ssml-").lower().replace("_", "-")
    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    tag_set = [{"Key": "sim2real", "Value": CHECK}]
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag_set})
    return bucket


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object Polly wrote, then the bucket; only NoSuchBucket counts as gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _settled(polly, task_id: str, budget_s: float) -> dict:
    """Read the task until it is completed or failed; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        task = polly.get_speech_synthesis_task(TaskId=task_id)["SynthesisTask"]
        if task["TaskStatus"] in ("completed", "failed"):
            return task
        if time.monotonic() > deadline:
            raise AssertionError(f"task still {task['TaskStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _budget_s(ctx) -> float:
    """Seconds a task wait may take, leaving the runner a minute for cleanup."""
    left = ctx.time_left()
    return 240.0 if left is None else max(30.0, min(240.0, left - 60))


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """StartSpeechSynthesisTask refuses unterminated SSML with InvalidSsmlException, with no task;
    the same request with well-formed SSML runs to completed and writes its audio to S3.
    """
    polly = ctx.client("polly")
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)
    request = {
        "OutputFormat": "mp3",
        "OutputS3BucketName": bucket,
        "OutputS3KeyPrefix": "ssml-audio",
        "TextType": "ssml",
        "VoiceId": "Joanna",
    }

    got = _refusal(
        ctx, polly, lambda: polly.start_speech_synthesis_task(Text=_BROKEN_SSML, **request)
    )
    assert got == ("InvalidSsmlException", "Invalid SSML request"), f"refusal was {got!r}"

    started = polly.start_speech_synthesis_task(Text=_VALID_SSML, **request)["SynthesisTask"]
    task_id = started["TaskId"]
    # the bucket must outlive the task that writes into it
    ctx.on_cleanup(lambda t=task_id: _settled(polly, t, 240))
    assert started["TextType"] == "ssml", f"task recorded TextType {started.get('TextType')!r}"

    done = _settled(polly, task_id, _budget_s(ctx))
    assert done["TaskStatus"] == "completed", (
        f"well-formed SSML task ended {done['TaskStatus']!r}: {done.get('TaskStatusReason')!r}"
    )

    keys = [
        item["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for item in page.get("Contents", [])
    ]
    # Polly names the object <prefix>.<TaskId>.<extension>; the refused request wrote nothing
    assert keys == [f"ssml-audio.{task_id}.mp3"], f"objects in the task bucket: {keys!r}"
    assert done["OutputUri"].endswith(f"/{keys[0]}"), f"OutputUri names {done['OutputUri']!r}"
    audio = s3.head_object(Bucket=bucket, Key=keys[0])
    assert audio["ContentLength"] > 0, f"audio object is {audio['ContentLength']!r} bytes"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
