"""pii-redaction-replaces-spoken-phone-number."""

from __future__ import annotations

import json
import re
import struct
import time
from urllib.parse import unquote, urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pii-redaction-replaces-spoken-phone-number"
GROUP = "data-plane"
SERVICES = ["polly", "s3", "transcribe"]

_TEXT = "Please call me back tomorrow. My phone number is two zero six, five five five, zero one four seven."
_RATE = 16000
_JOB_DEADLINE_S = 600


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


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """PII redaction of a spoken phone number writes a redacted transcript where [PII] stands in
    for the digits the unredacted transcript of the same job carries, the other words untouched.
    """
    polly = ctx.client("polly")
    s3 = ctx.client("s3")
    tx = ctx.client("transcribe")

    pcm = _speech(polly, _TEXT, "Joanna")
    bucket = _media_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="media/callback.wav", Body=_riff(pcm), ContentType="audio/wav")
    name = ctx.unique_name("sim2real-tx-pii-")
    _start(
        ctx,
        tx,
        _job_request(
            name,
            bucket,
            "media/callback.wav",
            ContentRedaction={
                "RedactionType": "PII",
                "RedactionOutput": "redacted_and_unredacted",
                "PiiEntityTypes": ["PHONE"],
            },
        ),
    )
    job = _await_completed(ctx, tx, name)
    assert job["ContentRedaction"]["RedactionOutput"] == "redacted_and_unredacted", (
        f"job ContentRedaction {job['ContentRedaction']!r}"
    )

    plain = _read_json(s3, bucket, job["Transcript"]["TranscriptFileUri"])["results"][
        "transcripts"
    ][0]["transcript"]
    redacted_uri = job["Transcript"]["RedactedTranscriptFileUri"]
    assert redacted_uri != job["Transcript"]["TranscriptFileUri"], (
        "redacted and unredacted transcripts share a URI"
    )
    redacted = _read_json(s3, bucket, redacted_uri)["results"]["transcripts"][0]["transcript"]

    digits = re.findall(r"\d", plain)
    assert len(digits) >= 7, f"unredacted transcript {plain!r} does not carry the spoken number"
    assert "[PII]" in redacted, f"redacted transcript {redacted!r} has no [PII] token"
    assert not re.findall(r"\d", redacted), f"digits survive redaction: {redacted!r}"
    kept = {"please", "call", "back", "phone", "number"}
    missing = kept - set(_tokens(redacted))
    assert not missing, f"redaction removed non-PII words {sorted(missing)!r}: {redacted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
