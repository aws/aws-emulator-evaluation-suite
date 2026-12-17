"""subtitle-files-srt-and-vtt-agree-with-transcript."""

from __future__ import annotations

import json
import re
import struct
import time
from urllib.parse import unquote, urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subtitle-files-srt-and-vtt-agree-with-transcript"
GROUP = "data-plane"
SERVICES = ["polly", "s3", "transcribe"]

_TEXT = (
    "The museum opens early on weekdays. Visitors can explore the painting galleries before lunch. "
    "Guided tours leave from the main hall every afternoon. The gift shop closes at sunset."
)
_RATE = 16000
_JOB_DEADLINE_S = 600
_STAMP = re.compile(r"^(\d{2}):(\d{2}):(\d{2})[,.](\d{3}) --> (\d{2}):(\d{2}):(\d{2})[,.](\d{3})$")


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


def _seconds(h: str, m: str, s: str, ms: str) -> float:
    return int(h) * 3600 + int(m) * 60 + int(s) + int(ms) / 1000.0


def _cues(text: str) -> list[tuple[list[str], float, float, str]]:
    """``(lines before the timing line, start, end, cue text)`` for each cue block."""
    cues = []
    for block in re.split(r"\n\s*\n", text.replace("\r\n", "\n").strip()):
        lines = block.split("\n")
        at = next((n for n, line in enumerate(lines) if _STAMP.match(line.strip())), None)
        if at is None:
            continue
        g = _STAMP.match(lines[at].strip()).groups()
        cues.append((lines[:at], _seconds(*g[:4]), _seconds(*g[4:]), " ".join(lines[at + 1 :])))
    return cues


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """Requesting srt and vtt subtitles with OutputStartIndex=1 writes both files beside the
    transcript, with matching, time-ordered cues numbered from 1 whose words are the transcript's items.
    """
    polly = ctx.client("polly")
    s3 = ctx.client("s3")
    tx = ctx.client("transcribe")

    pcm = _speech(polly, _TEXT, "Joanna")
    bucket = _media_bucket(ctx, s3)
    s3.put_object(
        Bucket=bucket, Key="media/narration.wav", Body=_riff(pcm), ContentType="audio/wav"
    )
    name = ctx.unique_name("sim2real-tx-subs-")
    _start(
        ctx,
        tx,
        _job_request(
            name,
            bucket,
            "media/narration.wav",
            Subtitles={"Formats": ["srt", "vtt"], "OutputStartIndex": 1},
        ),
    )
    job = _await_completed(ctx, tx, name)

    subs = job["Subtitles"]
    assert sorted(subs["Formats"]) == ["srt", "vtt"], f"subtitle formats {subs['Formats']!r}"
    uris = {u.rsplit(".", 1)[-1]: u for u in subs["SubtitleFileUris"]}
    assert sorted(uris) == ["srt", "vtt"], f"subtitle file URIs {subs['SubtitleFileUris']!r}"
    srt = (
        s3.get_object(Bucket=bucket, Key=_object_key(uris["srt"], bucket))["Body"]
        .read()
        .decode("utf-8")
    )
    vtt = (
        s3.get_object(Bucket=bucket, Key=_object_key(uris["vtt"], bucket))["Body"]
        .read()
        .decode("utf-8")
    )
    assert vtt.lstrip("\ufeff").startswith("WEBVTT"), (
        f"vtt file does not open with WEBVTT: {vtt[:60]!r}"
    )

    srt_cues, vtt_cues = _cues(srt), _cues(vtt)
    assert len(srt_cues) >= 2, f"expected several srt cues for four sentences, got {srt_cues!r}"
    numbers = [c[0][-1].strip() if c[0] else "" for c in srt_cues]
    assert numbers == [str(n) for n in range(1, len(srt_cues) + 1)], f"srt cue numbers {numbers!r}"
    assert [(c[1], c[2]) for c in srt_cues] == [(c[1], c[2]) for c in vtt_cues], (
        f"srt timings {[(c[1], c[2]) for c in srt_cues]!r} differ from vtt {[(c[1], c[2]) for c in vtt_cues]!r}"
    )
    starts = [c[1] for c in srt_cues]
    assert starts == sorted(starts), f"cue start times are not ordered: {starts!r}"
    assert all(c[2] >= c[1] for c in srt_cues), f"a cue ends before it starts: {srt_cues!r}"

    doc = _read_json(s3, bucket, job["Transcript"]["TranscriptFileUri"])
    heard = [
        t
        for item in doc["results"]["items"]
        if item["type"] == "pronunciation"
        for t in _tokens(item["alternatives"][0]["content"])
    ]
    assert heard, f"transcript has no pronunciation items: {doc['results']!r}"
    for label, cues in (("srt", srt_cues), ("vtt", vtt_cues)):
        shown = _tokens(" ".join(c[3] for c in cues))
        assert shown == heard, (
            f"{label} cue words {shown!r} differ from the transcript's items {heard!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
