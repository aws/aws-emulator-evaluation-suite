"""start-speech-synthesis-task-pcm-sample-rate-rejected."""
from __future__ import annotations

import re
import struct
import time
from urllib.parse import unquote, urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-speech-synthesis-task-pcm-sample-rate-rejected"
GROUP = "overly-permissive"
SERVICES = ["polly"]

_SPOKEN = "Raw audio at a rate the format allows."
_TERMINAL = ("completed", "failed")
# The modelled TaskId pattern.
_TASK_ID = re.compile(r"[a-zA-Z0-9_-]{1,100}")
# Mono 16-bit little-endian samples: 16000 per second, two bytes each.
_HALF_SECOND_BYTES = 16000
# Spoken audio peaks far above this; silence or zero-filled bytes stay below it.
_AUDIBLE_PEAK = 1000


def _gone_ok(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle_tasks(polly, task_ids: list, budget_s: float) -> None:
    """Wait until every task the check started has stopped writing to the bucket."""
    deadline = time.monotonic() + budget_s
    for task_id in list(task_ids):
        while True:
            status = polly.get_speech_synthesis_task(TaskId=task_id)["SynthesisTask"]["TaskStatus"]
            if status in _TERMINAL:
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"task {task_id!r} still {status!r} at bucket teardown")
            time.sleep(2)


def _drop_bucket(s3, polly, bucket: str, task_ids: list, budget_s: float) -> None:
    _settle_tasks(polly, task_ids, budget_s)
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn, started: list) -> tuple:
    """``(code, message)`` of the refusal; a task started by mistake is recorded, then raised."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    started.append(result["SynthesisTask"]["TaskId"])
    raise AssertionError(f"expected a refusal, but a task started: {result['SynthesisTask']!r}")


def _tasks_writing_to(polly, bucket: str, prefix: str) -> list:
    hits = []
    for page in polly.get_paginator("list_speech_synthesis_tasks").paginate():
        for task in page["SynthesisTasks"]:
            path = unquote(urlparse(task.get("OutputUri") or "").path)
            if path.startswith(f"/{bucket}/{prefix}"):
                hits.append(task["TaskId"])
    return hits


def _keys(s3, bucket: str, prefix: str) -> list:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return [o["Key"] for page in pages for o in page.get("Contents", [])]


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartSpeechSynthesisTask refuses pcm at 22050 Hz, a rate only mp3 and ogg_vorbis take, and
    starts nothing; at 16000 Hz the same task writes at least half a second of audible 16-bit pcm
    into the bucket.

    Reference: https://docs.aws.amazon.com/polly/latest/APIReference/API_StartSpeechSynthesisTask.html
    """
    polly = ctx.client("polly")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-pollyrate-").lower().replace("_", "-")[:63]
    started: list = []

    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(
        _gone_ok(lambda: _drop_bucket(s3, polly, bucket, started, 240.0), "NoSuchBucket")
    )
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    refused_prefix = "refused-rate/"
    code, message = _refusal(
        lambda: polly.start_speech_synthesis_task(
            Engine="standard",
            OutputFormat="pcm",
            SampleRate="22050",
            OutputS3BucketName=bucket,
            OutputS3KeyPrefix=refused_prefix,
            Text=_SPOKEN,
            VoiceId="Joanna",
        ),
        started,
    )
    assert (code, message) == ("InvalidSampleRateException", "Invalid SampleRate parameter"), (
        f"pcm at 22050 Hz answered {(code, message)!r}"
    )
    assert _tasks_writing_to(polly, bucket, refused_prefix) == [], (
        "the refused request left a task aimed at its prefix"
    )

    kept_prefix = "valid-rate/"
    task = polly.start_speech_synthesis_task(
        Engine="standard",
        OutputFormat="pcm",
        SampleRate="16000",
        OutputS3BucketName=bucket,
        OutputS3KeyPrefix=kept_prefix,
        Text=_SPOKEN,
        VoiceId="Joanna",
    )["SynthesisTask"]
    task_id = task["TaskId"]
    started.append(task_id)
    assert isinstance(task_id, str) and _TASK_ID.fullmatch(task_id), (
        f"the started task carries a TaskId of {len(str(task_id))} characters off the modelled pattern"
    )

    timeout_s = _budget_s(ctx, 180.0, 60)
    deadline = time.monotonic() + timeout_s
    while True:
        done = polly.get_speech_synthesis_task(TaskId=task_id)["SynthesisTask"]
        if done["TaskStatus"] in _TERMINAL:
            break
        if time.monotonic() >= deadline and timeout_s < 180.0:
            raise TimeoutError(
                f"task still {done['TaskStatus']!r}: the run budget ended first; not graded"
            )
        assert time.monotonic() < deadline, f"task still {done['TaskStatus']!r} at the deadline"
        time.sleep(2)
    assert done["TaskStatus"] == "completed", (
        f"the 16000 Hz task ended {done['TaskStatus']!r}: {done.get('TaskStatusReason')!r}"
    )
    assert (done["OutputFormat"], done["SampleRate"]) == ("pcm", "16000"), (
        f"the task reports format and rate {(done['OutputFormat'], done['SampleRate'])!r}"
    )

    keys = _keys(s3, bucket, kept_prefix)
    assert len(keys) == 1 and task_id in keys[0], f"objects under the prefix: {keys!r}"
    uri_path = unquote(urlparse(done["OutputUri"]).path)
    assert uri_path.endswith(f"/{keys[0]}"), f"OutputUri path {uri_path!r} names another object"
    audio = s3.get_object(Bucket=bucket, Key=keys[0])["Body"].read()
    assert len(audio) % 2 == 0 and len(audio) >= _HALF_SECOND_BYTES, (
        f"pcm output is {len(audio)} bytes; half a second of 16-bit samples at 16000 Hz is "
        f"{_HALF_SECOND_BYTES}, in whole samples"
    )
    peak = max(abs(s) for (s,) in struct.iter_unpack("<h", audio))
    assert peak >= _AUDIBLE_PEAK, f"the pcm samples peak at {peak}, below {_AUDIBLE_PEAK}"
    assert task_id in _tasks_writing_to(polly, bucket, kept_prefix), (
        "the completed task is not listed under its bucket and prefix"
    )
    assert _tasks_writing_to(polly, bucket, refused_prefix) == [], (
        "a task aimed at the refused prefix is listed beside the completed one"
    )
    assert _keys(s3, bucket, refused_prefix) == [], "an object landed under the refused prefix"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
