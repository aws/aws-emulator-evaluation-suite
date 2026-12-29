"""vocabulary-table-from-s3-renders-display-as-in-transcript."""
from __future__ import annotations

import io
import json
import time
import wave

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vocabulary-table-from-s3-renders-display-as-in-transcript"
GROUP = "custom-vocabulary"
SERVICES = ["s3", "transcribe"]

_WAIT_BUDGET_S = 900
_SPOKEN = "Next week our team flies to Tegucigalpa for the regional meeting."
_DISPLAY = "TGU-Capital"
_TABLE = f"Phrase\tSoundsLike\tIPA\tDisplayAs\nTegucigalpa\t\t\t{_DISPLAY}\n"
_JOB_GONE = "The requested job couldn't be found. Check the job name and try your request again."
_VOCAB_GONE = (
    "The requested vocabulary couldn't be found. Check the vocabulary name and try your request again."
)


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


def _gone(read, message: str) -> bool:
    """True when ``read`` is refused as not found with ``message``; raises on any other refusal."""
    try:
        read()
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "BadRequestException" and err.get("Message") == message:
            return True
        raise
    return False


def _remove_job(tx, name: str) -> None:
    try:
        tx.delete_transcription_job(TranscriptionJobName=name)
        return
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "BadRequestException":
            raise
        first = exc
    if not _gone(lambda: tx.get_transcription_job(TranscriptionJobName=name), _JOB_GONE):
        raise first


def _remove_vocabulary(tx, name: str) -> None:
    try:
        tx.delete_vocabulary(VocabularyName=name)
        return
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("BadRequestException", "NotFoundException"):
            raise
        first = exc
    if not _gone(lambda: tx.get_vocabulary(VocabularyName=name), _VOCAB_GONE):
        raise first


def _deadline(ctx) -> tuple[float, float]:
    left = ctx.time_left()
    cap = _WAIT_BUDGET_S if left is None else max(5.0, min(_WAIT_BUDGET_S, left - 90))
    return time.monotonic() + cap, cap


def _await_ready(ctx, tx, name: str) -> dict:
    deadline, cap = _deadline(ctx)
    pause = 2.0
    while True:
        vocab = tx.get_vocabulary(VocabularyName=name)
        if vocab["VocabularyState"] == "FAILED":
            raise AssertionError(f"vocabulary failed: {vocab.get('FailureReason')!r}")
        if vocab["VocabularyState"] == "READY":
            return vocab
        if time.monotonic() > deadline:
            raise AssertionError(f"vocabulary still {vocab['VocabularyState']!r} after {cap:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _await_jobs(ctx, tx, names: list[str]) -> None:
    deadline, cap = _deadline(ctx)
    pause, done = 2.0, set()
    while True:
        for name in names:
            if name in done:
                continue
            job = tx.get_transcription_job(TranscriptionJobName=name)["TranscriptionJob"]
            if job["TranscriptionJobStatus"] == "FAILED":
                raise AssertionError(f"job failed: {job.get('FailureReason')!r}")
            if job["TranscriptionJobStatus"] == "COMPLETED":
                done.add(name)
        if len(done) == len(names):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(names) - len(done)} job(s) not COMPLETED within {cap:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A vocabulary table read from S3 by CreateVocabulary reaches READY and its DisplayAs form
    replaces the spoken phrase in a transcript that names it, but not in one that does not.

    Reference: https://docs.aws.amazon.com/transcribe/latest/dg/custom-vocabulary-create-table.html
    """
    tx = ctx.client("transcribe")
    s3 = ctx.client("s3")
    polly = ctx.client("polly")

    bucket = ctx.unique_name("sim2real-xsvc-txvoc-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda b=bucket: _empty_and_remove(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="tables/places.txt", Body=_TABLE.encode())
    s3.put_object(Bucket=bucket, Key="media/trip.wav", Body=_speech_wav(polly, _SPOKEN))

    vocab = ctx.unique_name("sim2real-xsvc-places-")
    tx.create_vocabulary(
        VocabularyName=vocab,
        LanguageCode="en-US",
        VocabularyFileUri=f"s3://{bucket}/tables/places.txt",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=vocab: _remove_vocabulary(tx, n))
    ready = _await_ready(ctx, tx, vocab)
    assert ready["LanguageCode"] == "en-US", f"READY vocabulary has {ready['LanguageCode']!r}"

    with_vocab = ctx.unique_name("sim2real-xsvc-withvoc-")
    without_vocab = ctx.unique_name("sim2real-xsvc-novoc-")
    common = {
        "LanguageCode": "en-US",
        "Media": {"MediaFileUri": f"s3://{bucket}/media/trip.wav"},
        "OutputBucketName": bucket,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    tx.start_transcription_job(
        TranscriptionJobName=with_vocab, OutputKey="out/with.json",
        Settings={"VocabularyName": vocab}, **common,
    )
    ctx.on_cleanup(lambda n=with_vocab: _remove_job(tx, n))
    tx.start_transcription_job(TranscriptionJobName=without_vocab, OutputKey="out/without.json", **common)
    ctx.on_cleanup(lambda n=without_vocab: _remove_job(tx, n))
    _await_jobs(ctx, tx, [with_vocab, without_vocab])

    def transcript(key: str) -> str:
        doc = json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
        return doc["results"]["transcripts"][0]["transcript"]

    shaped = transcript("out/with.json")
    plain = transcript("out/without.json")
    assert _DISPLAY in shaped, f"transcript using the table lacks {_DISPLAY!r}: {shaped!r}"
    assert _DISPLAY not in plain, f"transcript without the table shows {_DISPLAY!r}: {plain!r}"
    assert "meeting" in plain.lower() and "meeting" in shaped.lower(), (
        f"a transcript lost the spoken word 'meeting': {shaped!r} / {plain!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
