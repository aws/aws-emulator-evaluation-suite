"""speaker-labels-without-max-speaker-labels-rejected."""

from __future__ import annotations

import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "speaker-labels-without-max-speaker-labels-rejected"
GROUP = "data-plane"
SERVICES = ["polly", "s3", "transcribe"]

_ABSENT = "The requested job couldn't be found. Check the job name and try your request again."
_RATE = 16000
_JOB_DEADLINE_S = 600
_TEXT = "Testing one two three, this is a short recording for the request checks"

REFUSED = (
    "BadRequestException",
    "To enable speaker labeling, you must set ShowSpeakerLabels to true and provide a value for MaxSpeakerLabels."
    " MaxSpeakerLabels must be between 2 and 10 and should be set to the expected number of speakers in the"
    " input audio.",
)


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


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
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
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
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


def _drop_job_if_present(tx, name: str) -> None:
    """Delete the job when it exists; the only answer that means it never did is the absent-job one."""
    try:
        _settle_and_delete_job(tx, name)
    except ClientError as exc:
        if (exc.response["Error"]["Code"], exc.response["Error"]["Message"]) != (
            "BadRequestException",
            _ABSENT,
        ):
            raise


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ShowSpeakerLabels without MaxSpeakerLabels is refused and creates no job; the same request
    with MaxSpeakerLabels set starts and completes under the same name.
    """
    polly = ctx.client("polly")
    s3 = ctx.client("s3")
    tx = ctx.client("transcribe")

    bucket = _media_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="media/short.wav", Body=_riff(_speech(polly, _TEXT, "Joanna")))
    name = ctx.unique_name("sim2real-tx-nomax-")
    broken = _job_request(name, bucket, "media/short.wav", Settings={"ShowSpeakerLabels": True})
    ctx.on_cleanup(lambda: _drop_job_if_present(tx, name))
    code, message = _refusal(lambda: tx.start_transcription_job(**broken))
    assert (code, message) == REFUSED, f"refusal was {(code, message)!r}"
    absent = _refusal(lambda: tx.get_transcription_job(TranscriptionJobName=name))
    assert absent == ("BadRequestException", _ABSENT), f"refused job reads back as {absent!r}"

    tx.start_transcription_job(
        **_job_request(
            name,
            bucket,
            "media/short.wav",
            Settings={"ShowSpeakerLabels": True, "MaxSpeakerLabels": 2},
        )
    )
    job = _await_completed(ctx, tx, name)
    assert job["Settings"]["MaxSpeakerLabels"] == 2, f"accepted job settings {job['Settings']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
