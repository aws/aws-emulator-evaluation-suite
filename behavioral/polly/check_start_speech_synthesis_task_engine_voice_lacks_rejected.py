"""start-speech-synthesis-task-engine-voice-lacks-rejected."""
from __future__ import annotations

import re
import time
from urllib.parse import unquote, urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-speech-synthesis-task-engine-voice-lacks-rejected"
GROUP = "overly-permissive"
SERVICES = ["polly"]

_LINE = "A Welsh English voice reads this sentence aloud."
_DONE = ("completed", "failed")
# TaskId as the model constrains it.
_TASK_ID_SHAPE = re.compile(r"[a-zA-Z0-9_-]{1,100}")


def _only_missing(undo, *not_found: str):
    """A cleanup running ``undo()``; it swallows only the listed not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _empty_and_delete(s3, polly, bucket: str, task_ids: list, budget_s: float) -> None:
    """Wait out every task aimed at ``bucket``, then remove its objects and the bucket."""
    deadline = time.monotonic() + budget_s
    for task_id in list(task_ids):
        while polly.get_speech_synthesis_task(TaskId=task_id)["SynthesisTask"][
            "TaskStatus"
        ] not in _DONE:
            if time.monotonic() > deadline:
                raise AssertionError(f"task {task_id!r} still running when the bucket must go")
            time.sleep(2)
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _refused(fn, launched: list) -> tuple:
    """``(code, message)`` the call is refused with; a task it starts is kept for teardown."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    launched.append(answer["SynthesisTask"]["TaskId"])
    raise AssertionError(f"the call started a task instead: {answer['SynthesisTask']!r}")


def _task_ids_for(polly, bucket: str, prefix: str) -> list:
    found = []
    for page in polly.get_paginator("list_speech_synthesis_tasks").paginate():
        for task in page["SynthesisTasks"]:
            path = unquote(urlparse(task.get("OutputUri") or "").path)
            if path.startswith(f"/{bucket}/{prefix}"):
                found.append(task["TaskId"])
    return found


def _objects(s3, bucket: str, prefix: str) -> list:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return [o["Key"] for page in pages for o in page.get("Contents", [])]


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartSpeechSynthesisTask refuses an engine the chosen voice lacks and starts no task, while
    the same voice on the engine it has completes and writes mp3 audio into the bucket.

    Reference: https://docs.aws.amazon.com/polly/latest/APIReference/API_StartSpeechSynthesisTask.html
    """
    polly = ctx.client("polly")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-pollyeng-").lower().replace("_", "-")[:63]
    launched: list = []

    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(
        _only_missing(lambda: _empty_and_delete(s3, polly, bucket, launched, 240.0), "NoSuchBucket")
    )
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    voices = polly.describe_voices(LanguageCode="en-GB-WLS")["Voices"]
    geraint = [v for v in voices if v["Id"] == "Geraint"]
    assert len(geraint) == 1, f"en-GB-WLS voices: {[v['Id'] for v in voices]!r}"
    engines = geraint[0]["SupportedEngines"]
    assert "standard" in engines and "neural" not in engines, f"Geraint engines: {engines!r}"

    denied_prefix = "wrong-engine/"
    got = _refused(
        lambda: polly.start_speech_synthesis_task(
            Engine="neural",
            OutputFormat="mp3",
            OutputS3BucketName=bucket,
            OutputS3KeyPrefix=denied_prefix,
            Text=_LINE,
            VoiceId="Geraint",
        ),
        launched,
    )
    assert got == ("ValidationException", "This voice does not support the selected engine: neural"), (
        f"Geraint on the neural engine answered {got!r}"
    )
    assert _task_ids_for(polly, bucket, denied_prefix) == [], (
        "the refused request left a task aimed at its prefix"
    )

    ok_prefix = "own-engine/"
    task_id = polly.start_speech_synthesis_task(
        Engine="standard",
        OutputFormat="mp3",
        OutputS3BucketName=bucket,
        OutputS3KeyPrefix=ok_prefix,
        Text=_LINE,
        VoiceId="Geraint",
    )["SynthesisTask"]["TaskId"]
    launched.append(task_id)
    assert isinstance(task_id, str) and _TASK_ID_SHAPE.fullmatch(task_id), (
        f"StartSpeechSynthesisTask returned a TaskId of {len(str(task_id))} characters "
        "outside 1-100 letters, digits, '_' and '-'"
    )

    timeout_s = _budget_s(ctx, 180.0, 60)
    deadline = time.monotonic() + timeout_s
    while True:
        task = polly.get_speech_synthesis_task(TaskId=task_id)["SynthesisTask"]
        if task["TaskStatus"] in _DONE:
            break
        if time.monotonic() >= deadline and timeout_s < 180.0:
            raise TimeoutError(
                f"task still {task['TaskStatus']!r}: the run budget ended first; not graded"
            )
        assert time.monotonic() < deadline, f"task still {task['TaskStatus']!r} at the deadline"
        time.sleep(2)
    assert task["TaskStatus"] == "completed", (
        f"the standard-engine task ended {task['TaskStatus']!r}: {task.get('TaskStatusReason')!r}"
    )
    assert (task["Engine"], task["VoiceId"]) == ("standard", "Geraint"), (
        f"the task reports engine and voice {(task['Engine'], task['VoiceId'])!r}"
    )

    written = _objects(s3, bucket, ok_prefix)
    assert len(written) == 1 and task_id in written[0], f"objects under the prefix: {written!r}"
    path = unquote(urlparse(task["OutputUri"]).path)
    assert path.endswith(f"/{written[0]}"), f"OutputUri path {path!r} names another object"
    head = s3.get_object(Bucket=bucket, Key=written[0])["Body"].read()[:3]
    mp3_start = head == b"ID3" or (len(head) >= 2 and head[0] == 0xFF and head[1] & 0xE0 == 0xE0)
    assert mp3_start, f"the written object does not open as mp3: {head!r}"
    assert task_id in _task_ids_for(polly, bucket, ok_prefix), (
        "the completed task is not listed under its bucket and prefix"
    )
    assert _task_ids_for(polly, bucket, denied_prefix) == [], (
        "a task aimed at the refused prefix is listed beside the completed one"
    )
    assert _objects(s3, bucket, denied_prefix) == [], "an object landed under the refused prefix"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
