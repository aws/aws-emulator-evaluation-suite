"""start-transcription-job-language-options-without-identify-language-rejected."""

from __future__ import annotations

import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-transcription-job-language-options-without-identify-language-rejected"
GROUP = "language-settings"
SERVICES = ["polly", "s3", "transcribe"]

SAMPLE_RATE = 16000
NOT_FOUND = "The requested job couldn't be found. Check the job name and try your request again."
REFUSED = "You must set IdentifyLanguage or IdentifyMultipleLanguages to true when specifying LanguageOptions"


def _wav(pcm: bytes) -> bytes:
    """A 16-bit mono RIFF/WAVE container around raw little-endian PCM samples."""
    header = b"RIFF" + struct.pack("<I", 36 + len(pcm)) + b"WAVE"
    header += b"fmt " + struct.pack("<IHHIIHH", 16, 1, 1, SAMPLE_RATE, SAMPLE_RATE * 2, 2, 16)
    return header + b"data" + struct.pack("<I", len(pcm)) + pcm


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(
        f"expected a refusal, but the job was accepted: {result.get('TranscriptionJob')!r}"
    )


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _not_found(exc: ClientError) -> bool:
    err = exc.response["Error"]
    return (err["Code"], err.get("Message")) == ("BadRequestException", NOT_FOUND)


def _job_state(tx, name: str):
    try:
        return tx.get_transcription_job(TranscriptionJobName=name)["TranscriptionJob"]
    except ClientError as exc:
        if _not_found(exc):
            return None
        raise


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _remove_job(tx, name: str) -> None:
    """Wait for the job to stop running, then delete it."""
    deadline = time.monotonic() + 40
    job = _job_state(tx, name)
    while (
        job
        and job["TranscriptionJobStatus"] not in ("COMPLETED", "FAILED")
        and time.monotonic() < deadline
    ):
        time.sleep(2)
        job = _job_state(tx, name)
    if job is None:
        return
    try:
        tx.delete_transcription_job(TranscriptionJobName=name)
    except ClientError as exc:
        if not _not_found(exc):
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """LanguageOptions without IdentifyLanguage is refused and leaves no job behind,
    while the same request without LanguageOptions completes.
    """
    polly = ctx.client("polly")
    s3 = ctx.client("s3")
    tx = ctx.client("transcribe")

    bucket = ctx.unique_name("sim2real-asrneg-").lower()[:63].rstrip("-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    pcm = polly.synthesize_speech(
        Text="The kitchen window faces a quiet garden.",
        VoiceId="Joanna",
        Engine="standard",
        OutputFormat="pcm",
        SampleRate=str(SAMPLE_RATE),
    )["AudioStream"].read()
    s3.put_object(Bucket=bucket, Key="speech.wav", Body=_wav(pcm), ContentType="audio/wav")

    name = ctx.unique_name("sim2real-asrneg-")
    base = {
        "TranscriptionJobName": name,
        "Media": {"MediaFileUri": f"s3://{bucket}/speech.wav"},
        "MediaFormat": "wav",
        "OutputBucketName": bucket,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    broken = {**base, "LanguageCode": "en-US", "LanguageOptions": ["en-US", "es-US"]}
    legal = {**base, "LanguageCode": "en-US"}

    ctx.on_cleanup(lambda n=name: _remove_job(tx, n))
    got = _refusal(lambda: tx.start_transcription_job(**broken))
    assert got == ("BadRequestException", REFUSED), f"refused request answered {got!r}"
    assert _job_state(tx, name) is None, "the refused request left a job behind under its name"

    tx.start_transcription_job(**legal)
    deadline = time.monotonic() + _budget_s(ctx, 600.0)
    job = _job_state(tx, name)
    pause = 2.0
    while job is None or job["TranscriptionJobStatus"] not in ("COMPLETED", "FAILED"):
        if time.monotonic() >= deadline:
            note = (
                f"control job {name} never became readable"
                if job is None
                else f"control job still {job['TranscriptionJobStatus']!r}"
            )
            if _budget_spent(ctx):
                raise TimeoutError(note)
            raise AssertionError(note)
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
        job = _job_state(tx, name)
    assert job["TranscriptionJobStatus"] == "COMPLETED", (
        f"the legal neighbour ended {job['TranscriptionJobStatus']!r}: {job.get('FailureReason')!r}"
    )
    assert job["LanguageCode"] == "en-US", (
        f"the control job transcribed as {job.get('LanguageCode')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
