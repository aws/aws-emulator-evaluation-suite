"""transcript-object-sse-s3-without-key-and-sse-kms-with-named-key."""
from __future__ import annotations

import io
import json
import re
import time
import wave

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transcript-object-sse-s3-without-key-and-sse-kms-with-named-key"
GROUP = "encryption"
SERVICES = ["s3", "transcribe"]

_JOB_BUDGET_S = 900
_SPOKEN = "The harbor lights flicker over the water every evening."
_JOB_GONE = "The requested job couldn't be found. Check the job name and try your request again."


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _speech_wav(polly, text: str) -> bytes:
    """16 kHz mono WAV of ``text`` spoken by a standard voice."""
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


def _schedule_key_removal(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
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


def _await_completed(ctx, tx, names: list[str]) -> dict:
    """Poll each job until COMPLETED, raising at once on FAILED and at the deadline."""
    left = ctx.time_left()
    cap = _JOB_BUDGET_S if left is None else max(5.0, min(_JOB_BUDGET_S, left - 90))
    deadline = time.monotonic() + cap
    pause, done = 2.0, {}
    while True:
        for name in names:
            if name in done:
                continue
            job = tx.get_transcription_job(TranscriptionJobName=name)["TranscriptionJob"]
            status = job["TranscriptionJobStatus"]
            if status == "FAILED":
                raise AssertionError(f"job failed: {job.get('FailureReason')!r}")
            if status == "COMPLETED":
                done[name] = job
        if len(done) == len(names):
            return done
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(names) - len(done)} job(s) not COMPLETED within {cap:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A transcript written with no OutputEncryptionKMSKeyId is stored with SSE-S3 (AES256),
    while the same job naming a customer key stores it SSE-KMS under exactly that key. The KMS
    key is only a prerequisite; the encryption graded is what S3 reports on the transcript object.

    Reference: https://docs.aws.amazon.com/transcribe/latest/dg/data-encryption.html
    """
    tx = ctx.client("transcribe")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    polly = ctx.client("polly")

    key_arn = kms.create_key(
        Description="sim2real transcript output key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _schedule_key_removal(kms, k))
    key_shape = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{re.escape(ctx.account)}:key/[0-9a-f-]{{36}}"
    assert re.fullmatch(key_shape, key_arn), (
        f"CreateKey returned key ARN {key_arn!r}, expected one matching {key_shape!r}"
    )

    bucket = ctx.unique_name("sim2real-xsvc-txenc-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda b=bucket: _empty_and_remove(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="in/harbor.wav", Body=_speech_wav(polly, _SPOKEN))

    plain_job = ctx.unique_name("sim2real-xsvc-plain-")
    sealed_job = ctx.unique_name("sim2real-xsvc-sealed-")
    common = {
        "LanguageCode": "en-US",
        "Media": {"MediaFileUri": f"s3://{bucket}/in/harbor.wav"},
        "OutputBucketName": bucket,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    tx.start_transcription_job(TranscriptionJobName=plain_job, OutputKey="plain/out.json", **common)
    ctx.on_cleanup(lambda n=plain_job: _remove_job(tx, n))
    tx.start_transcription_job(
        TranscriptionJobName=sealed_job, OutputKey="sealed/out.json",
        OutputEncryptionKMSKeyId=key_arn, **common,
    )
    ctx.on_cleanup(lambda n=sealed_job: _remove_job(tx, n))

    _await_completed(ctx, tx, [plain_job, sealed_job])

    plain_head = s3.head_object(Bucket=bucket, Key="plain/out.json")
    assert plain_head.get("ServerSideEncryption") == "AES256", (
        f"transcript without a key has ServerSideEncryption {plain_head.get('ServerSideEncryption')!r}, "
        "expected 'AES256'"
    )
    assert "SSEKMSKeyId" not in plain_head, (
        f"transcript without a key names a KMS key: {'SSEKMSKeyId' in plain_head!r}"
    )

    sealed_head = s3.head_object(Bucket=bucket, Key="sealed/out.json")
    assert sealed_head.get("ServerSideEncryption") == "aws:kms", (
        f"transcript with a key has ServerSideEncryption {sealed_head.get('ServerSideEncryption')!r}, "
        "expected 'aws:kms'"
    )
    assert sealed_head.get("SSEKMSKeyId") == key_arn, (
        "transcript with a key is sealed under a different key: "
        f"same={sealed_head.get('SSEKMSKeyId') == key_arn!r}"
    )

    for key, job in (("plain/out.json", plain_job), ("sealed/out.json", sealed_job)):
        doc = json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
        text = doc["results"]["transcripts"][0]["transcript"].lower()
        assert doc["jobName"] == job, f"{key} names job {doc['jobName']!r}, expected {job!r}"
        assert "harbor" in text, f"{key} transcript lacks the spoken word 'harbor': {text!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
