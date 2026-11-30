"""start-medical-transcription-job-reused-name-rejected."""
from __future__ import annotations

import io
import json
import time
import wave

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-medical-transcription-job-reused-name-rejected"
GROUP = "naming"
SERVICES = ["transcribe"]

_CONFLICT = ("ConflictException",
             "The requested job name already exists. Use a different job name.")
_MISSING = ("BadRequestException",
            "The requested job couldn't be found. Check the job name and try your request again.")


def _chirp_wav() -> bytes:
    """Two seconds of 16 kHz mono PCM: a sawtooth ramp, valid audio with no speech."""
    rate = 16000
    samples = bytearray()
    for i in range(2 * rate):
        level = ((i % 64) - 32) * 20
        samples += level.to_bytes(2, "little", signed=True)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(bytes(samples))
    return buf.getvalue()


def _error_of(fn):
    """(code, message) ``fn`` is refused with; raises if it succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _finished(tx, name: str, budget_s: float) -> dict:
    """GetMedicalTranscriptionJob polled until COMPLETED or FAILED."""
    stop = time.monotonic() + budget_s
    while True:
        job = tx.get_medical_transcription_job(MedicalTranscriptionJobName=name)
        job = job["MedicalTranscriptionJob"]
        if job["TranscriptionJobStatus"] in ("COMPLETED", "FAILED"):
            return job
        if time.monotonic() > stop:
            raise AssertionError(f"medical job still {job['TranscriptionJobStatus']!r}")
        time.sleep(2)


def _remove_job(ctx, tx, name: str) -> None:
    """Delete the job once it is terminal; a job that is already gone is clean."""
    try:
        _finished(tx, name, max(30.0, min(400.0, ctx.time_left() - 30)))
        tx.delete_medical_transcription_job(MedicalTranscriptionJobName=name)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err["Message"]) != _MISSING:
            raise


def _remove_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """StartMedicalTranscriptionJob refuses a name an existing medical job holds, keeps that job's
    type and output as they were, and accepts a request under a fresh name.
    """
    tx = ctx.client("transcribe")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-medname-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="audio/visit.wav", Body=_chirp_wav())

    def start(job_name: str, kind: str, key: str):
        return tx.start_medical_transcription_job(
            MedicalTranscriptionJobName=job_name, LanguageCode="en-US",
            Media={"MediaFileUri": f"s3://{bucket}/audio/visit.wav"},
            OutputBucketName=bucket, OutputKey=key, Specialty="PRIMARYCARE", Type=kind,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    held = ctx.unique_name("sim2real-medname-")
    start(held, "CONVERSATION", "notes/held.json")
    ctx.on_cleanup(lambda: _remove_job(ctx, tx, held))

    refused = _error_of(lambda: start(held, "DICTATION", "notes/reuse.json"))
    assert refused == _CONFLICT, f"reusing a medical job name gave {refused!r}, want {_CONFLICT!r}"

    fresh = ctx.unique_name("sim2real-medname-")
    start(fresh, "DICTATION", "notes/fresh.json")
    ctx.on_cleanup(lambda: _remove_job(ctx, tx, fresh))

    kept = _finished(tx, held, 400)
    assert kept["TranscriptionJobStatus"] == "COMPLETED", (
        f"the held job ended {kept['TranscriptionJobStatus']!r}: {kept.get('FailureReason')!r}"
    )
    assert kept["Type"] == "CONVERSATION", (
        f"the refused request changed the held job's Type to {kept['Type']!r}"
    )
    body = json.loads(s3.get_object(Bucket=bucket, Key="notes/held.json")["Body"].read())
    assert body["jobName"] == held, f"held transcript names {body.get('jobName')!r}, not {held!r}"

    other = _finished(tx, fresh, 400)
    assert (other["TranscriptionJobStatus"], other["Type"]) == ("COMPLETED", "DICTATION"), (
        f"the fresh-name job ended {other['TranscriptionJobStatus']!r} with Type "
        f"{other['Type']!r}: {other.get('FailureReason')!r}"
    )
    body = json.loads(s3.get_object(Bucket=bucket, Key="notes/fresh.json")["Body"].read())
    assert body["jobName"] == fresh, f"fresh transcript names {body.get('jobName')!r}"

    written = {o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix="notes/")["Contents"]}
    assert "notes/reuse.json" not in written, (
        f"the refused request still wrote its output; objects are {sorted(written)!r}"
    )

    tx.delete_medical_transcription_job(MedicalTranscriptionJobName=held)
    after = _error_of(lambda: tx.get_medical_transcription_job(MedicalTranscriptionJobName=held))
    assert after == _MISSING, f"reading the deleted medical job gave {after!r}, want {_MISSING!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
