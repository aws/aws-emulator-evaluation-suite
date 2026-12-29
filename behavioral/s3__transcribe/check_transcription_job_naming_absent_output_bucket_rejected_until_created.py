"""transcription-job-naming-absent-output-bucket-rejected-until-created."""
from __future__ import annotations

import io
import json
import time
import wave

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transcription-job-naming-absent-output-bucket-rejected-until-created"
GROUP = "output-location"
SERVICES = ["s3", "transcribe"]

_JOB_BUDGET_S = 900
_SPOKEN = "Seven copper kettles stood along the kitchen shelf."
_NO_BUCKET = "The specified S3 bucket doesn't exist. Make sure the bucket exists and try your request again."
_JOB_GONE = "The requested job couldn't be found. Check the job name and try your request again."


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an acceptance raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {result!r}")


def _speech_wav(polly, text: str) -> bytes:
    pcm = polly.synthesize_speech(
        Text=text, OutputFormat="pcm", SampleRate="16000", VoiceId="Joanna"
    )["AudioStream"].read()
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(16000)
        w.writeframes(pcm)
    return buf.getvalue()


def _make_bucket(ctx, s3, name: str) -> None:
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=name, **where)
    ctx.on_cleanup(lambda b=name: _empty_and_remove(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _empty_and_remove(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _remove_job(tx, name: str) -> None:
    """Delete a transcription job; a job that was never created or is already gone is clean."""
    try:
        tx.delete_transcription_job(TranscriptionJobName=name)
        return
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "BadRequestException":
            raise
        first = exc
    try:
        tx.get_transcription_job(TranscriptionJobName=name)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "BadRequestException" and err.get("Message") == _JOB_GONE:
            return
        raise
    raise first


def _start_once_bucket_visible(tx, request: dict) -> dict:
    """Start the job, retrying only the absent-bucket refusal while a new bucket propagates."""
    pause = 1.0
    for attempt in range(8):
        try:
            return tx.start_transcription_job(**request)["TranscriptionJob"]
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 7 or (err["Code"], err.get("Message")) != ("BadRequestException", _NO_BUCKET):
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable: the start loop always returns or raises")


def _await_completed(ctx, tx, name: str) -> dict:
    left = ctx.time_left()
    cap = _JOB_BUDGET_S if left is None else max(5.0, min(_JOB_BUDGET_S, left - 90))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        job = tx.get_transcription_job(TranscriptionJobName=name)["TranscriptionJob"]
        if job["TranscriptionJobStatus"] == "FAILED":
            raise AssertionError(f"job failed: {job.get('FailureReason')!r}")
        if job["TranscriptionJobStatus"] == "COMPLETED":
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {job['TranscriptionJobStatus']!r} after {cap:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartTranscriptionJob naming an OutputBucketName that does not exist is refused with
    BadRequestException and creates no job; once that bucket exists the same request succeeds.
    """
    tx = ctx.client("transcribe")
    s3 = ctx.client("s3")
    polly = ctx.client("polly")

    media_bucket = ctx.unique_name("sim2real-xsvc-txin-").lower()
    _make_bucket(ctx, s3, media_bucket)
    s3.put_object(Bucket=media_bucket, Key="kettles.wav", Body=_speech_wav(polly, _SPOKEN))
    out_bucket = ctx.unique_name("sim2real-xsvc-txout-").lower()

    job = ctx.unique_name("sim2real-xsvc-outbkt-")
    request = {
        "TranscriptionJobName": job,
        "LanguageCode": "en-US",
        "Media": {"MediaFileUri": f"s3://{media_bucket}/kettles.wav"},
        "OutputBucketName": out_bucket,
        "OutputKey": "result.json",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    # Registered before the refused call, so a wrongly accepted job is still removed.
    ctx.on_cleanup(lambda n=job: _remove_job(tx, n))
    refused = _refusal(lambda: tx.start_transcription_job(**request))
    assert refused == ("BadRequestException", _NO_BUCKET), (
        f"absent output bucket answered {refused!r}"
    )

    lookup = _refusal(lambda: tx.get_transcription_job(TranscriptionJobName=job))
    assert lookup == ("BadRequestException", _JOB_GONE), (
        f"the refused job is readable or answers differently: {lookup!r}"
    )

    _make_bucket(ctx, s3, out_bucket)
    started = _start_once_bucket_visible(tx, request)
    assert started["TranscriptionJobName"] == job, (
        f"accepted job is named {started['TranscriptionJobName']!r}, expected {job!r}"
    )

    _await_completed(ctx, tx, job)
    doc = json.loads(s3.get_object(Bucket=out_bucket, Key="result.json")["Body"].read())
    text = doc["results"]["transcripts"][0]["transcript"].lower()
    assert "kettles" in text, f"transcript in the new bucket lacks 'kettles': {text!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
