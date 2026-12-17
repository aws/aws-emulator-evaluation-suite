"""transcript-word-times-track-synthesized-speech-marks."""

from __future__ import annotations

import json
import re
import struct
import time
from urllib.parse import unquote, urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transcript-word-times-track-synthesized-speech-marks"
GROUP = "data-plane"
SERVICES = ["polly", "s3", "transcribe"]

_SENTENCE = "Bright yellow lanterns guided eleven tired sailors home across the windy bay"
_RATE = 16000
_JOB_DEADLINE_S = 600
_MIN_RECOVERY = 0.7
_MARK_TOLERANCE = 0.5
_TAIL_TOLERANCE = 0.3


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


def _object_key(uri: str, bucket: str) -> str:
    path = unquote(urlparse(uri).path).lstrip("/")
    return path[len(bucket) + 1 :] if path.startswith(bucket + "/") else path


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a batch transcript of synthesized speech every recovered word starts within 0.5 s of the
    synthesizer's word mark, the recovered words reach to within one word of both ends of the
    sentence, and items are time-ordered within the audio.
    """
    polly = ctx.client("polly")
    s3 = ctx.client("s3")
    tx = ctx.client("transcribe")

    pcm = polly.synthesize_speech(
        Text=_SENTENCE,
        VoiceId="Joanna",
        Engine="standard",
        OutputFormat="pcm",
        SampleRate=str(_RATE),
    )["AudioStream"].read()
    marks_raw = (
        polly.synthesize_speech(
            Text=_SENTENCE,
            VoiceId="Joanna",
            Engine="standard",
            OutputFormat="json",
            SpeechMarkTypes=["word"],
        )["AudioStream"]
        .read()
        .decode()
    )
    marks = [json.loads(line) for line in marks_raw.splitlines() if line.strip()]
    spoken = _tokens(_SENTENCE)
    assert [_tokens(m["value"])[0] for m in marks] == spoken, (
        f"word marks {marks!r} do not follow the text"
    )
    duration = len(pcm) / (_RATE * 2)
    assert duration > 2.0, f"synthesized audio lasts only {duration:.2f} s"

    bucket = ctx.unique_name("sim2real-tx-marks-").lower()
    cfg = (
        {}
        if ctx.region == "us-east-1"
        else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    )
    s3.create_bucket(Bucket=bucket, **cfg)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), ("NoSuchBucket",)))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="media/sentence.wav", Body=_riff(pcm), ContentType="audio/wav")

    job_name = ctx.unique_name("sim2real-tx-marks-")
    tx.start_transcription_job(
        TranscriptionJobName=job_name,
        LanguageCode="en-US",
        MediaFormat="wav",
        MediaSampleRateHertz=_RATE,
        Media={"MediaFileUri": f"s3://{bucket}/media/sentence.wav"},
        OutputBucketName=bucket,
        OutputKey="transcripts/",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _settle_and_delete_job(tx, job_name), _JOB_GONE))
    job = _await_completed(ctx, tx, job_name)

    key = _object_key(job["Transcript"]["TranscriptFileUri"], bucket)
    doc = json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
    items = [i for i in doc["results"]["items"] if i["type"] == "pronunciation"]
    assert items, f"transcript has no pronunciation items: {doc['results']!r}"

    starts = [float(i["start_time"]) for i in items]
    ends = [float(i["end_time"]) for i in items]
    assert starts == sorted(starts), f"item start times are not non-decreasing: {starts!r}"
    bad = [(s, e) for s, e in zip(starts, ends, strict=True) if e < s]
    assert not bad, f"items end before they start: {bad!r}"
    assert ends[-1] <= duration + _TAIL_TOLERANCE, (
        f"last item ends at {ends[-1]} s, past the {duration:.3f} s audio plus {_TAIL_TOLERANCE} s"
    )

    # Pair each spoken word with the next unused transcript item carrying the same token.
    heard = [(_tokens(i["alternatives"][0]["content"]) or [""])[0] for i in items]
    cursor, pairs = 0, []
    for pos, (mark, word) in enumerate(zip(marks, spoken, strict=True)):
        for idx in range(cursor, len(heard)):
            if heard[idx] == word:
                pairs.append((pos, word, mark["time"] / 1000.0, starts[idx]))
                cursor = idx + 1
                break
    recovered = len(pairs) / len(spoken)
    assert recovered >= _MIN_RECOVERY, (
        f"recovered {len(pairs)}/{len(spoken)} words in order; transcript heard {heard!r}"
    )
    matched = [(pos, w) for pos, w, _, _ in pairs]
    assert matched[0][0] <= 1 and matched[-1][0] >= len(spoken) - 2, (
        f"the recovered words {matched!r} do not reach within one word of both ends of {spoken!r}"
    )
    drift = [(w, m, s) for _, w, m, s in pairs if abs(s - m) > _MARK_TOLERANCE]
    assert not drift, (
        f"words whose start time is more than {_MARK_TOLERANCE} s from their mark: {drift!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
