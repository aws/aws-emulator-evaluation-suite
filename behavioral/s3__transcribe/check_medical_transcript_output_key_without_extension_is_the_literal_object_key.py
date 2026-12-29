"""medical-transcript-output-key-without-extension-is-the-literal-object-key."""
from __future__ import annotations

import io
import json
import time
import wave

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "medical-transcript-output-key-without-extension-is-the-literal-object-key"
GROUP = "output-location"
SERVICES = ["s3", "transcribe"]

_JOB_BUDGET_S = 900
_SPOKEN = "The patient was told to take one aspirin tablet each morning with breakfast."
_OUTPUT_KEY = "visits/followup"
_JOB_GONE = "The requested job couldn't be found. Check the job name and try your request again."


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


def _remove_medical_job(tx, name: str) -> None:
    """Delete a medical transcription job; one already gone is clean."""
    try:
        tx.delete_medical_transcription_job(MedicalTranscriptionJobName=name)
        return
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "BadRequestException":
            raise
        first = exc
    try:
        tx.get_medical_transcription_job(MedicalTranscriptionJobName=name)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "BadRequestException" and err.get("Message") == _JOB_GONE:
            return
        raise
    raise first


def _await_completed(ctx, tx, name: str) -> dict:
    left = ctx.time_left()
    cap = _JOB_BUDGET_S if left is None else max(5.0, min(_JOB_BUDGET_S, left - 90))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        job = tx.get_medical_transcription_job(MedicalTranscriptionJobName=name)[
            "MedicalTranscriptionJob"
        ]
        if job["TranscriptionJobStatus"] == "FAILED":
            raise AssertionError(f"medical job failed: {job.get('FailureReason')!r}")
        if job["TranscriptionJobStatus"] == "COMPLETED":
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"medical job still {job['TranscriptionJobStatus']!r} after {cap:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A medical job's OutputKey with no extension is the transcript's exact object key in
    OutputBucketName (no <key>/<job>.json), SSE-S3 encrypted, and its summary reports CUSTOMER_BUCKET.

    Reference: https://docs.aws.amazon.com/transcribe/latest/APIReference/API_StartMedicalTranscriptionJob.html
    """
    tx = ctx.client("transcribe")
    s3 = ctx.client("s3")
    polly = ctx.client("polly")

    bucket = ctx.unique_name("sim2real-xsvc-txmed-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda b=bucket: _empty_and_remove(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="dictation/aspirin.wav", Body=_speech_wav(polly, _SPOKEN))

    job = ctx.unique_name("sim2real-xsvc-medout-")
    tx.start_medical_transcription_job(
        MedicalTranscriptionJobName=job,
        LanguageCode="en-US",
        Media={"MediaFileUri": f"s3://{bucket}/dictation/aspirin.wav"},
        OutputBucketName=bucket,
        OutputKey=_OUTPUT_KEY,
        Specialty="PRIMARYCARE",
        Type="DICTATION",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=job: _remove_medical_job(tx, n))
    _await_completed(ctx, tx, job)

    nested_key = f"{_OUTPUT_KEY}/{job}.json"
    listed = [
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for o in page.get("Contents", [])
    ]
    assert _OUTPUT_KEY in listed and nested_key not in listed, (
        f"bucket holds {listed!r}, expected the transcript at {_OUTPUT_KEY!r} and nothing at {nested_key!r}"
    )
    head = s3.head_object(Bucket=bucket, Key=_OUTPUT_KEY)
    assert head.get("ServerSideEncryption") == "AES256", (
        f"medical transcript ServerSideEncryption is {head.get('ServerSideEncryption')!r}, expected 'AES256'"
    )
    doc = json.loads(s3.get_object(Bucket=bucket, Key=_OUTPUT_KEY)["Body"].read())
    text = doc["results"]["transcripts"][0]["transcript"].lower()
    assert doc["jobName"] == job, f"transcript names job {doc['jobName']!r}, expected {job!r}"
    assert "aspirin" in text, f"medical transcript lacks the dictated 'aspirin': {text!r}"

    summaries, token = [], None
    while (ctx.time_left() or 900.0) > 30:
        page = tx.list_medical_transcription_jobs(
            JobNameContains=job, **({"NextToken": token} if token else {})
        )
        summaries += [
            s for s in page["MedicalTranscriptionJobSummaries"]
            if s["MedicalTranscriptionJobName"] == job
        ]
        token = page.get("NextToken")
        if not token:
            break
    assert [s.get("OutputLocationType") for s in summaries] == ["CUSTOMER_BUCKET"], (
        f"job summaries report output locations {[s.get('OutputLocationType') for s in summaries]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
