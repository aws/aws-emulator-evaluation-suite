"""medical-dictation-in-british-english-rejected."""

from __future__ import annotations

import io
import json
import time
import wave

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "medical-dictation-in-british-english-rejected"
GROUP = "pipeline"
SERVICES = ["comprehendmedical", "polly", "s3", "transcribe"]

_HZ = 16000
_SPOKEN = "The patient was prescribed metformin for diabetes."
_ABSENT = "The requested job couldn't be found. Check the job name and try your request again."
_REFUSED = (
    "Medical transcription isn't supported in this language. "
    "Check the list of supported languages and try your request again."
)


def _recording(polly) -> bytes:
    """Polly's 16 kHz PCM for the spoken line, framed by the check as a mono WAV."""
    pcm = polly.synthesize_speech(
        Text=_SPOKEN, OutputFormat="pcm", SampleRate=str(_HZ), VoiceId="Matthew", Engine="standard"
    )["AudioStream"].read()
    assert len(pcm) > _HZ, f"Polly returned only {len(pcm)} PCM bytes"
    out = io.BytesIO()
    with wave.open(out, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(_HZ)
        w.writeframes(pcm)
    return out.getvalue()


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _err(exc: ClientError) -> tuple[str, str]:
    return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _read(tx, name: str) -> dict:
    return tx.get_medical_transcription_job(MedicalTranscriptionJobName=name)[
        "MedicalTranscriptionJob"
    ]


def _settled(tx, name: str, budget_s: float) -> dict:
    """The job once it is COMPLETED or FAILED; raises when ``budget_s`` runs out first."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        job = _read(tx, name)
        if job["TranscriptionJobStatus"] in ("COMPLETED", "FAILED"):
            return job
        if time.monotonic() > deadline:
            raise AssertionError(
                f"job still {job['TranscriptionJobStatus']!r} after {budget_s:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _remove_job(tx, name: str, budget_s: float) -> None:
    try:
        _settled(tx, name, budget_s)
        tx.delete_medical_transcription_job(MedicalTranscriptionJobName=name)
    except ClientError as exc:
        if _err(exc) == ("BadRequestException", _ABSENT):
            return
        raise


def _seconds(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 40.0))


def _refusal(ctx, tx, name: str, start) -> tuple[str, str]:
    """The (code, message) ``start()`` is refused with; an accepted job is cleaned up, then fails."""
    try:
        start()
    except ClientError as exc:
        return _err(exc)
    ctx.on_cleanup(lambda n=name: _remove_job(tx, n, _seconds(ctx, 300.0)))
    raise AssertionError("a medical transcription job with LanguageCode en-GB was accepted")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Medical transcription refuses Polly speech submitted as en-GB and creates no job; the same
    request as en-US transcribes to text in which InferRxNorm finds metformin at its offsets.
    """
    polly = ctx.client("polly")
    s3 = ctx.client("s3")
    tx = ctx.client("transcribe")
    cm = ctx.client("comprehendmedical")

    bucket = ctx.unique_name("sim2real-xsvc-medlang-").lower()[:63].rstrip("-")
    spec = {"Bucket": bucket}
    # us-east-1 refuses an explicit LocationConstraint; elsewhere it places the bucket in this Region.
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda b=bucket: _empty_bucket_then_delete(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="media/line.wav", Body=_recording(polly))

    name = ctx.unique_name("sim2real-xsvc-medlang-")

    def start(language: str) -> dict:
        return tx.start_medical_transcription_job(
            MedicalTranscriptionJobName=name,
            LanguageCode=language,
            MediaFormat="wav",
            Media={"MediaFileUri": f"s3://{bucket}/media/line.wav"},
            OutputBucketName=bucket,
            OutputKey="text/line.json",
            Specialty="PRIMARYCARE",
            Type="DICTATION",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    got = _refusal(ctx, tx, name, lambda: start("en-GB"))
    assert got == ("BadRequestException", _REFUSED), f"en-GB medical job refused with {got!r}"

    try:
        leaked = _read(tx, name)
    except ClientError as exc:
        assert _err(exc) == ("BadRequestException", _ABSENT), (
            f"reading the refused job gave {_err(exc)!r}"
        )
    else:
        raise AssertionError(
            f"the refused job exists with status {leaked['TranscriptionJobStatus']!r}"
        )
    assert not s3.list_objects_v2(Bucket=bucket, Prefix="text/").get("Contents"), (
        "the refused job wrote output under text/"
    )

    start("en-US")
    ctx.on_cleanup(lambda n=name: _remove_job(tx, n, _seconds(ctx, 300.0)))
    job = _settled(tx, name, _seconds(ctx, 600.0))
    assert job["TranscriptionJobStatus"] == "COMPLETED", (
        f"en-US control ended {job['TranscriptionJobStatus']!r}: {job.get('FailureReason')!r}"
    )
    body = json.loads(s3.get_object(Bucket=bucket, Key="text/line.json")["Body"].read())
    text = body["results"]["transcripts"][0]["transcript"]
    hits = [e for e in cm.infer_rx_norm(Text=text)["Entities"] if "metformin" in e["Text"].lower()]
    assert len(hits) == 1, f"InferRxNorm found {len(hits)} metformin entities in {text!r}"
    assert text[hits[0]["BeginOffset"] : hits[0]["EndOffset"]] == hits[0]["Text"], (
        f"offsets {hits[0]['BeginOffset']}..{hits[0]['EndOffset']} do not index {hits[0]['Text']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
