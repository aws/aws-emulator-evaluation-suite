"""start-speech-synthesis-task-generative-speech-marks-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-speech-synthesis-task-generative-speech-marks-rejected"
GROUP = "speech-marks"
SERVICES = ["polly"]

_TEXT = "Every spoken word gets its own mark"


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
    bucket = ctx.unique_name("sim2real-polly-marks-").lower().replace("_", "-")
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


def _bucket_keys(s3, bucket: str) -> list[str]:
    """Every object key in the check's own bucket, sorted."""
    return sorted(
        item["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for item in page.get("Contents", [])
    )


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
    """StartSpeechSynthesisTask refuses word speech marks on the generative engine, with no task;
    on the neural engine the same request completes with one word mark per word of the text.

    Reference: https://docs.aws.amazon.com/polly/latest/dg/speechmarks.html
    """
    polly = ctx.client("polly")
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)
    request = {
        "OutputFormat": "json",
        "OutputS3BucketName": bucket,
        "OutputS3KeyPrefix": "marks",
        "SpeechMarkTypes": ["word"],
        "Text": _TEXT,
        "VoiceId": "Ruth",
    }

    got = _refusal(
        ctx, polly, lambda: polly.start_speech_synthesis_task(Engine="generative", **request)
    )
    assert got == (
        "ValidationException",
        "The selected speech mark type - word - is not supported for this engine: generative",
    ), f"refusal was {got!r}"

    started = polly.start_speech_synthesis_task(Engine="neural", **request)["SynthesisTask"]
    task_id = started["TaskId"]
    # the bucket must outlive the task that writes into it
    ctx.on_cleanup(lambda t=task_id: _settled(polly, t, 240))

    done = _settled(polly, task_id, _budget_s(ctx))
    assert done["TaskStatus"] == "completed", (
        f"neural speech-mark task ended {done['TaskStatus']!r}: {done.get('TaskStatusReason')!r}"
    )
    assert done["Engine"] == "neural", f"task kept Engine {done.get('Engine')!r}"

    marks_key = f"marks.{task_id}.marks"
    # the refused request wrote nothing into the check's bucket
    keys = _bucket_keys(s3, bucket)
    assert keys == [marks_key], f"objects in the check's bucket: {keys!r}"

    body = s3.get_object(Bucket=bucket, Key=marks_key)["Body"].read().decode()
    marks = [json.loads(line) for line in body.splitlines() if line.strip()]
    kinds = sorted({m["type"] for m in marks})
    assert kinds == ["word"], f"mark types: {kinds!r}"
    spoken = [m["value"] for m in marks]
    assert spoken == _TEXT.split(), f"word marks spell {spoken!r}"
    for m in marks:
        framed = _TEXT[m["start"]:m["end"]]
        assert framed == m["value"], f"mark offsets frame {framed!r}, not its word: {m!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
