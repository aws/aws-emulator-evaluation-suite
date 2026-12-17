"""transcript-keeps-spliced-sentences-in-audio-order."""

from __future__ import annotations

import json
import re
import struct
import time
from urllib.parse import unquote, urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transcript-keeps-spliced-sentences-in-audio-order"
GROUP = "data-plane"
SERVICES = ["polly", "s3", "transcribe"]

_FIRST = "The orange kite drifted slowly above the quiet harbor"
_SECOND = "Seven violins played softly inside an old stone cathedral"
_RATE = 16000
_GAP_S = 1.0
_JOB_DEADLINE_S = 600
_MIN_RECOVERY = 0.7
_EDGE_TOLERANCE = 0.5


def _tokens(text: str) -> list[str]:
    return re.findall(r"[a-z0-9']+", text.lower())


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


def _await_completed(ctx, tx, name: str) -> dict:
    left = ctx.time_left() or _JOB_DEADLINE_S
    deadline = time.monotonic() + min(_JOB_DEADLINE_S, max(30.0, left - 60))
    pause = 2.0
    while True:
        job = tx.get_transcription_job(TranscriptionJobName=name)["TranscriptionJob"]
        status = job["TranscriptionJobStatus"]
        if status == "COMPLETED":
            return job
        if status == "FAILED":
            raise AssertionError(f"transcription job failed: {job.get('FailureReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"transcription job still {status!r} at the deadline")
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
    """Two sentences synthesized apart and spliced with a second of silence come back in audio
    order: every recovered word of the first precedes every recovered word of the second, in time too.
    """
    polly = ctx.client("polly")
    s3 = ctx.client("s3")
    tx = ctx.client("transcribe")

    first = _speech(polly, _FIRST, "Joanna")
    second = _speech(polly, _SECOND, "Joanna")
    splice = len(first) / (_RATE * 2)
    audio = first + b"\x00\x00" * int(_RATE * _GAP_S) + second

    bucket = _media_bucket(ctx, s3)
    s3.put_object(
        Bucket=bucket, Key="media/spliced.wav", Body=_riff(audio), ContentType="audio/wav"
    )
    name = ctx.unique_name("sim2real-tx-order-")
    _start(ctx, tx, _job_request(name, bucket, "media/spliced.wav"))
    job = _await_completed(ctx, tx, name)

    doc = _read_json(s3, bucket, job["Transcript"]["TranscriptFileUri"])
    items = [i for i in doc["results"]["items"] if i["type"] == "pronunciation"]
    heard = [
        (
            (_tokens(i["alternatives"][0]["content"]) or [""])[0],
            float(i["start_time"]),
            float(i["end_time"]),
        )
        for i in items
    ]
    only_first = set(_tokens(_FIRST)) - set(_tokens(_SECOND))
    only_second = set(_tokens(_SECOND)) - set(_tokens(_FIRST))
    first_hits = [(n, w) for n, w in enumerate(heard) if w[0] in only_first]
    second_hits = [(n, w) for n, w in enumerate(heard) if w[0] in only_second]
    words = [w[0] for w in heard]
    assert len({w[0] for _, w in first_hits}) >= _MIN_RECOVERY * len(only_first), (
        f"first sentence recovered {sorted({w[0] for _, w in first_hits})!r} of {sorted(only_first)!r}: {words!r}"
    )
    assert len({w[0] for _, w in second_hits}) >= _MIN_RECOVERY * len(only_second), (
        f"second sentence recovered {sorted({w[0] for _, w in second_hits})!r} of {sorted(only_second)!r}: {words!r}"
    )
    last_first = max(n for n, _ in first_hits)
    first_second = min(n for n, _ in second_hits)
    assert last_first < first_second, (
        f"words of the two sentences interleave in the transcript: {words!r}"
    )
    late_first = [w for _, w in first_hits if w[2] > splice + _EDGE_TOLERANCE]
    assert not late_first, (
        f"first-sentence words end after the {splice:.2f} s splice: {late_first!r}"
    )
    early_second = [w for _, w in second_hits if w[1] < splice + _GAP_S - _EDGE_TOLERANCE]
    assert not early_second, (
        f"second-sentence words start before the audio resumes at {splice + _GAP_S:.2f} s: {early_second!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
