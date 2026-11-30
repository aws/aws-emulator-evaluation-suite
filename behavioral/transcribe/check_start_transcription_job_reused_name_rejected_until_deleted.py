"""start-transcription-job-reused-name-rejected-until-deleted."""
from __future__ import annotations

import io
import json
import math
import struct
import time
import wave

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-transcription-job-reused-name-rejected-until-deleted"
GROUP = "naming"
SERVICES = ["transcribe"]

_TERMINAL = ("COMPLETED", "FAILED")
# Transcribe answers a read or delete of a job that does not exist with this 400.
_MISSING = ("BadRequestException",
            "The requested job couldn't be found. Check the job name and try your request again.")


def _tone_wav(seconds: float = 3.0, rate: int = 8000) -> bytes:
    """A quiet 440 Hz mono PCM tone, a valid media file with no speech in it."""
    frames = b"".join(
        struct.pack("<h", int(900 * math.sin(2 * math.pi * 440 * i / rate)))
        for i in range(int(seconds * rate))
    )
    out = io.BytesIO()
    with wave.open(out, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(rate)
        wav.writeframes(frames)
    return out.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _is_missing(exc: ClientError) -> bool:
    err = exc.response["Error"]
    return (err["Code"], err["Message"]) == _MISSING


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _settle(tx, name: str, budget_s: float) -> dict:
    """Poll GetTranscriptionJob until the job reaches COMPLETED or FAILED."""
    deadline = time.monotonic() + budget_s
    while True:
        job = tx.get_transcription_job(TranscriptionJobName=name)["TranscriptionJob"]
        if job["TranscriptionJobStatus"] in _TERMINAL:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(
                f"job still {job['TranscriptionJobStatus']!r} after {budget_s:.0f}s"
            )
        time.sleep(2)


def _drop_job(ctx, tx, name: str) -> None:
    """Wait for the job to stop writing, then delete it; already gone is clean."""
    try:
        _settle(tx, name, max(30.0, min(400.0, ctx.time_left() - 30)))
        tx.delete_transcription_job(TranscriptionJobName=name)
    except ClientError as exc:
        if not _is_missing(exc):
            raise


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A transcription job name stays taken while its job exists, running or finished, and a reuse
    leaves the original untouched; once the job is deleted the same name starts a new job.
    """
    tx = ctx.client("transcribe")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-tjname-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="input/tone.wav", Body=_tone_wav())
    media = {"MediaFileUri": f"s3://{bucket}/input/tone.wav"}

    name = ctx.unique_name("sim2real-tjname-")
    first = dict(TranscriptionJobName=name, Media=media, MediaFormat="wav",
                 OutputBucketName=bucket, Tags=[{"Key": "sim2real", "Value": CHECK}])
    tx.start_transcription_job(LanguageCode="en-US", OutputKey="out/first.json", **first)
    ctx.on_cleanup(lambda: _drop_job(ctx, tx, name))

    conflict = ("ConflictException",
                "The requested job name already exists. Use a different job name.")
    early = _refusal(lambda: tx.start_transcription_job(
        LanguageCode="es-US", OutputKey="out/second.json", **first))
    assert early == conflict, f"reusing a live job's name gave {early!r}, expected {conflict!r}"

    done = _settle(tx, name, 400)
    assert done["TranscriptionJobStatus"] == "COMPLETED", (
        f"the first job ended {done['TranscriptionJobStatus']!r}: {done.get('FailureReason')!r}"
    )
    assert done["LanguageCode"] == "en-US", (
        f"the refused reuse changed the job's language to {done['LanguageCode']!r}"
    )
    transcript = json.loads(s3.get_object(Bucket=bucket, Key="out/first.json")["Body"].read())
    assert transcript["jobName"] == name, (
        f"the transcript object names job {transcript.get('jobName')!r}, expected {name!r}"
    )
    stray = s3.list_objects_v2(Bucket=bucket, Prefix="out/second")
    assert stray.get("KeyCount", 0) == 0, (
        f"the refused reuse wrote output: {[o['Key'] for o in stray.get('Contents', [])]!r}"
    )

    late = _refusal(lambda: tx.start_transcription_job(
        LanguageCode="es-US", OutputKey="out/second.json", **first))
    assert late == conflict, f"reusing a finished job's name gave {late!r}, expected {conflict!r}"

    tx.delete_transcription_job(TranscriptionJobName=name)
    gone = _refusal(lambda: tx.get_transcription_job(TranscriptionJobName=name))
    assert gone == _MISSING, f"reading the deleted job gave {gone!r}, expected {_MISSING!r}"

    tx.start_transcription_job(LanguageCode="es-US", OutputKey="out/second.json", **first)
    again = _settle(tx, name, 400)
    assert again["TranscriptionJobStatus"] == "COMPLETED", (
        f"the job started under the freed name ended {again['TranscriptionJobStatus']!r}: "
        f"{again.get('FailureReason')!r}"
    )
    assert again["LanguageCode"] == "es-US", (
        f"the job under the freed name reads language {again['LanguageCode']!r}, expected 'es-US'"
    )
    second = json.loads(s3.get_object(Bucket=bucket, Key="out/second.json")["Body"].read())
    assert second["jobName"] == name, (
        f"the new transcript names job {second.get('jobName')!r}, expected {name!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
