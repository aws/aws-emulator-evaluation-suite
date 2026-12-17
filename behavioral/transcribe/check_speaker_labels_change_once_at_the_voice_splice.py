"""speaker-labels-change-once-at-the-voice-splice."""

from __future__ import annotations

import json
import struct
import time
from urllib.parse import unquote, urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "speaker-labels-change-once-at-the-voice-splice"
GROUP = "data-plane"
SERVICES = ["polly", "s3", "transcribe"]

_FIRST = "Good morning everyone, thank you for joining the weekly planning call today"
_SECOND = "Thanks for having me, I will share the budget numbers for next quarter"
_RATE = 16000
_GAP_S = 1.0
_JOB_DEADLINE_S = 600
_EDGE_TOLERANCE = 0.75
# Share of each side's segment time its dominant speaker label must hold.
_DOMINANT_SHARE = 0.9


def _riff(pcm: bytes) -> bytes:
    """A mono 16-bit PCM WAV container around ``pcm``, carrying nothing but the sample format."""
    header = struct.pack(
        "<4sI4s4sIHHIIHH4sI",
        b"RIFF",
        36 + len(pcm),
        b"WAVE",
        b"fmt ",
        16,
        1,
        1,
        _RATE,
        _RATE * 2,
        2,
        16,
        b"data",
        len(pcm),
    )
    return header + pcm


def _speech(polly, text: str, voice: str, text_type: str = "text") -> bytes:
    return polly.synthesize_speech(
        Text=text, TextType=text_type, VoiceId=voice, OutputFormat="pcm", SampleRate=str(_RATE)
    )["AudioStream"].read()


# Transcribe reports an absent transcription job with this code and message.
_JOB_GONE = (
    "BadRequestException",
    "The requested job couldn't be found. Check the job name and try your request again.",
)


def _teardown(undo, *gone: tuple[str, ...]):
    """``undo``, treating as done only a refusal that matches one of ``gone`` exactly.

    Each entry is ``(code,)`` or ``(code, message)``.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            err = exc.response["Error"]
            if any(g == (err.get("Code"), err.get("Message"))[: len(g)] for g in gone):
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _media_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-tx-media-").lower()
    cfg = (
        {}
        if ctx.region == "us-east-1"
        else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    )
    s3.create_bucket(Bucket=bucket, **cfg)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), ("NoSuchBucket",)))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _settle_and_delete_job(tx, name: str) -> None:
    """Wait (bounded) for the job to stop running, then delete it."""
    for _ in range(20):
        status = tx.get_transcription_job(TranscriptionJobName=name)["TranscriptionJob"][
            "TranscriptionJobStatus"
        ]
        if status in ("COMPLETED", "FAILED"):
            break
        time.sleep(2)
    tx.delete_transcription_job(TranscriptionJobName=name)


def _job_request(name: str, bucket: str, key: str, **extra) -> dict:
    request = {
        "TranscriptionJobName": name,
        "LanguageCode": "en-US",
        "MediaFormat": "wav",
        "MediaSampleRateHertz": _RATE,
        "Media": {"MediaFileUri": f"s3://{bucket}/{key}"},
        "OutputBucketName": bucket,
        "OutputKey": "transcripts/",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    request.update(extra)
    return request


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 60 s, never below 30 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 60.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 65.0


def _await_completed(ctx, tx, name: str) -> dict:
    deadline = time.monotonic() + _budget_s(ctx, _JOB_DEADLINE_S)
    pause = 2.0
    while True:
        job = tx.get_transcription_job(TranscriptionJobName=name)["TranscriptionJob"]
        status = job["TranscriptionJobStatus"]
        if status == "COMPLETED":
            return job
        if status == "FAILED":
            raise AssertionError(f"transcription job failed: {job.get('FailureReason')!r}")
        if time.monotonic() > deadline:
            note = f"transcription job still {status!r} at the deadline"
            if _budget_spent(ctx):
                raise TimeoutError(note)
            raise AssertionError(note)
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _start(ctx, tx, request: dict) -> None:
    tx.start_transcription_job(**request)
    name = request["TranscriptionJobName"]
    ctx.on_cleanup(_teardown(lambda: _settle_and_delete_job(tx, name), _JOB_GONE))


def _object_key(uri: str, bucket: str) -> str:
    path = unquote(urlparse(uri).path).lstrip("/")
    return path[len(bucket) + 1 :] if path.startswith(bucket + "/") else path


def _read_json(s3, bucket: str, uri: str) -> dict:
    return json.loads(s3.get_object(Bucket=bucket, Key=_object_key(uri, bucket))["Body"].read())


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """Speaker partitioning with MaxSpeakerLabels=2 over two synthesized voices spliced with a second
    of silence reports two speakers, and the speech before the splice and the speech after it are
    each dominated (by segment time) by a different one of the two labels.
    """
    polly = ctx.client("polly")
    s3 = ctx.client("s3")
    tx = ctx.client("transcribe")

    first = _speech(polly, _FIRST, "Joanna")
    second = _speech(polly, _SECOND, "Matthew")
    splice = len(first) / (_RATE * 2)
    audio = first + b"\x00\x00" * int(_RATE * _GAP_S) + second

    bucket = _media_bucket(ctx, s3)
    s3.put_object(
        Bucket=bucket, Key="media/dialogue.wav", Body=_riff(audio), ContentType="audio/wav"
    )
    name = ctx.unique_name("sim2real-tx-spk-")
    _start(
        ctx,
        tx,
        _job_request(
            name,
            bucket,
            "media/dialogue.wav",
            Settings={"ShowSpeakerLabels": True, "MaxSpeakerLabels": 2},
        ),
    )
    job = _await_completed(ctx, tx, name)
    assert (
        job["Settings"]["ShowSpeakerLabels"] is True and job["Settings"]["MaxSpeakerLabels"] == 2
    ), f"job settings {job['Settings']!r} do not carry the requested speaker partitioning"

    doc = _read_json(s3, bucket, job["Transcript"]["TranscriptFileUri"])
    labels = doc["results"]["speaker_labels"]
    assert labels["speakers"] == 2, f"speaker_labels.speakers is {labels['speakers']!r}, expected 2"
    spans = [
        (seg["speaker_label"], float(seg["start_time"]), float(seg["end_time"]))
        for seg in labels["segments"]
    ]
    assert {label for label, _, _ in spans} == {"spk_0", "spk_1"}, (
        f"segment labels {sorted({label for label, _, _ in spans})!r} are not spk_0 and spk_1"
    )
    # A side holds the segments wholly within it; the tolerance absorbs edge silence.
    sides = {
        "before the splice": [x for x in spans if x[2] <= splice + _EDGE_TOLERANCE],
        "after the splice": [x for x in spans if x[1] >= splice + _GAP_S - _EDGE_TOLERANCE],
    }
    dominant = {}
    for side, members in sides.items():
        held: dict[str, float] = {}
        for label, start, end in members:
            held[label] = held.get(label, 0.0) + (end - start)
        assert held and sum(held.values()) > 0, f"no speaker segment lies {side} ({splice:.2f} s)"
        top = max(held, key=held.get)
        share = held[top] / sum(held.values())
        assert share >= _DOMINANT_SHARE, (
            f"{side}: {top} holds {share:.0%} of the segment time {held!r}, below {_DOMINANT_SHARE:.0%}"
        )
        dominant[side] = top
    assert dominant["before the splice"] != dominant["after the splice"], (
        f"one label dominates both voices: {dominant!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
