"""transcription-job-output-key-slash-decides-object-name."""
from __future__ import annotations

import io
import json
import time
import wave
from urllib.parse import unquote, urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transcription-job-output-key-slash-decides-object-name"
GROUP = "output"
SERVICES = ["transcribe"]

_GONE = ("BadRequestException",
         "The requested job couldn't be found. Check the job name and try your request again.")


def _pulse_wav() -> bytes:
    """Two seconds of 16 kHz mono PCM: short clicks every 50 ms over silence."""
    rate = 16000
    pcm = bytearray()
    for i in range(2 * rate):
        value = 1200 if i % 800 < 8 else 0
        pcm += value.to_bytes(2, "little", signed=True)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(bytes(pcm))
    return buf.getvalue()


def _wait_done(tx, name: str, budget_s: float) -> dict:
    """GetTranscriptionJob polled until COMPLETED or FAILED."""
    end = time.monotonic() + budget_s
    while True:
        job = tx.get_transcription_job(TranscriptionJobName=name)["TranscriptionJob"]
        if job["TranscriptionJobStatus"] in ("COMPLETED", "FAILED"):
            return job
        if time.monotonic() > end:
            raise AssertionError(f"job still {job['TranscriptionJobStatus']!r} at its deadline")
        time.sleep(2)


def _cleanup_job(ctx, tx, name: str) -> None:
    """Delete the job once terminal; its not-found answer means already deleted."""
    try:
        _wait_done(tx, name, max(30.0, min(400.0, ctx.time_left() - 30)))
        tx.delete_transcription_job(TranscriptionJobName=name)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err["Message"]) != _GONE:
            raise


def _cleanup_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _status_of(s3, bucket: str, key: str) -> int:
    """The HTTP status HeadObject answers for ``key``."""
    try:
        return s3.head_object(Bucket=bucket, Key=key)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


def _uri_key(job: dict, bucket: str) -> str:
    """The object key TranscriptFileUri names, for a path-style or virtual-hosted URI."""
    path = unquote(urlparse(job["Transcript"]["TranscriptFileUri"]).path).lstrip("/")
    return path[len(bucket) + 1:] if path.startswith(f"{bucket}/") else path


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """OutputKey without a trailing slash is the transcript's exact object key; with one it is a
    folder holding <job name>.json. TranscriptFileUri names the object each job wrote.
    """
    tx = ctx.client("transcribe")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-tjkey-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _cleanup_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="media/clicks.wav", Body=_pulse_wav())

    plain = ctx.unique_name("sim2real-tjkey-")
    slashed = ctx.unique_name("sim2real-tjkey-")
    for job_name, key in ((plain, "reports/daily"), (slashed, "archive/weekly/")):
        tx.start_transcription_job(
            TranscriptionJobName=job_name, LanguageCode="en-GB", MediaFormat="wav",
            Media={"MediaFileUri": f"s3://{bucket}/media/clicks.wav"},
            OutputBucketName=bucket, OutputKey=key,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(lambda n=job_name: _cleanup_job(ctx, tx, n))

    want = {plain: "reports/daily", slashed: f"archive/weekly/{slashed}.json"}
    not_written = {plain: f"reports/daily/{plain}.json", slashed: "archive/weekly"}
    for job_name, key in want.items():
        job = _wait_done(tx, job_name, 400)
        assert job["TranscriptionJobStatus"] == "COMPLETED", (
            f"job ended {job['TranscriptionJobStatus']!r}: {job.get('FailureReason')!r}"
        )
        named = _uri_key(job, bucket)
        assert named == key, f"TranscriptFileUri names key {named!r}, expected {key!r}"
        transcript = json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
        assert (transcript["jobName"], transcript["status"]) == (job_name, "COMPLETED"), (
            f"object {key!r} holds job {transcript.get('jobName')!r} "
            f"status {transcript.get('status')!r}"
        )
        other = _status_of(s3, bucket, not_written[job_name])
        assert other == 404, f"HeadObject on {not_written[job_name]!r} answered {other!r}, not 404"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
