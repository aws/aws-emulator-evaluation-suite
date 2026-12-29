"""transcription-job-declared-sample-rate-mismatch-fails-with-reason."""
from __future__ import annotations

import math
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transcription-job-declared-sample-rate-mismatch-fails-with-reason"
GROUP = "job-failure"
SERVICES = ["transcribe"]

_RATE = 16000
_GONE = "The requested job couldn't be found. Check the job name and try your request again."
_MISMATCH = "The specified sample rate does not match the detected sample rate."


def _pcm_wav(seconds: float, rate: int, hz: float) -> bytes:
    """A mono 16-bit PCM RIFF file holding a quiet sine tone."""
    frames = b"".join(
        struct.pack("<h", int(3000 * math.sin(2 * math.pi * hz * i / rate)))
        for i in range(int(seconds * rate))
    )
    fmt = struct.pack("<4sIHHIIHH", b"fmt ", 16, 1, 1, rate, rate * 2, 2, 16)
    data = struct.pack("<4sI", b"data", len(frames)) + frames
    return struct.pack("<4sI4s", b"RIFF", 4 + len(fmt) + len(data), b"WAVE") + fmt + data


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object the jobs and the check wrote, then the bucket."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_job(tx, name: str) -> None:
    """Delete a job once it has stopped running; a job already gone is done."""
    deadline = time.monotonic() + 240
    pause = 2.0
    while True:
        try:
            state = tx.get_transcription_job(TranscriptionJobName=name)["TranscriptionJob"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "BadRequestException" and err.get("Message") == _GONE:
                return
            raise
        if state["TranscriptionJobStatus"] in ("COMPLETED", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"job {name} still {state['TranscriptionJobStatus']} at teardown")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    tx.delete_transcription_job(TranscriptionJobName=name)


def _settle(ctx, tx, names: list[str]) -> dict:
    """Each named job's final record, read until all of them stop running."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(30.0, left - 90.0)
    done: dict = {}
    pause = 2.0
    while True:
        for name in names:
            if name not in done:
                job = tx.get_transcription_job(TranscriptionJobName=name)["TranscriptionJob"]
                if job["TranscriptionJobStatus"] in ("COMPLETED", "FAILED"):
                    done[name] = job
        if len(done) == len(names):
            return done
        if time.monotonic() > deadline:
            raise AssertionError(f"jobs still running at the deadline: {sorted(set(names) - set(done))!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _transcripts(s3, bucket: str, prefix: str) -> list[str]:
    """Transcript documents under ``prefix``; the write-access probe file a job leaves is not one."""
    found = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        found.extend(o["Key"] for o in page.get("Contents", []) if o["Key"].endswith(".json"))
    return sorted(found)


def _listed_failed(tx, name: str) -> list[dict]:
    """The FAILED listing's entries for ``name``, read until the listing shows the job (bounded)."""
    give_up = time.monotonic() + 60
    while True:
        rows = tx.list_transcription_jobs(Status="FAILED", JobNameContains=name)["TranscriptionJobSummaries"]
        hits = [r for r in rows if r["TranscriptionJobName"] == name]
        if hits or time.monotonic() > give_up:
            return hits
        time.sleep(2)


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A job declaring 8000 Hz for a 16000 Hz WAV object ends FAILED with the documented FailureReason and
    writes no transcript, while the same object declared at 16000 Hz completes and writes one.

    Reference: https://docs.aws.amazon.com/transcribe/latest/APIReference/API_TranscriptionJob.html
    """
    tx = ctx.client("transcribe")
    s3 = ctx.client("s3")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-txrate-").lower().rstrip("-")
    create = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region; not a Region pin.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})
    s3.put_object(Bucket=bucket, Key="media/tone.wav", Body=_pcm_wav(2.0, _RATE, 440.0))
    media = {"MediaFileUri": f"s3://{bucket}/media/tone.wav"}

    good = ctx.unique_name("sim2real-txrate-ok-")
    bad = ctx.unique_name("sim2real-txrate-bad-")
    for name, hz, folder in ((good, _RATE, "ok/"), (bad, _RATE // 2, "bad/")):
        started = tx.start_transcription_job(
            TranscriptionJobName=name, LanguageCode="en-US", MediaFormat="wav", MediaSampleRateHertz=hz,
            Media=media, OutputBucketName=bucket, OutputKey=folder, Tags=tag,
        )["TranscriptionJob"]
        ctx.on_cleanup(lambda n=name: _drop_job(tx, n))
        assert started["TranscriptionJobName"] == name, f"start answered job {started['TranscriptionJobName']!r}"
        assert started.get("MediaSampleRateHertz") == hz, (
            f"start echoed MediaSampleRateHertz {started.get('MediaSampleRateHertz')!r}, sent {hz!r}"
        )

    final = _settle(ctx, tx, [good, bad])
    ok, failed = final[good], final[bad]
    assert ok["TranscriptionJobStatus"] == "COMPLETED", (
        f"the 16000 Hz job ended {ok['TranscriptionJobStatus']!r}: {ok.get('FailureReason')!r}"
    )
    assert failed["TranscriptionJobStatus"] == "FAILED", (
        f"the 8000 Hz job ended {failed['TranscriptionJobStatus']!r}, expected FAILED"
    )
    assert failed.get("FailureReason") == _MISMATCH, (
        f"FailureReason was {failed.get('FailureReason')!r}, expected {_MISMATCH!r}"
    )
    assert "TranscriptFileUri" not in failed.get("Transcript", {}), (
        f"the failed job names a transcript: {failed.get('Transcript')!r}"
    )

    listed = _listed_failed(tx, bad)
    assert len(listed) == 1, f"ListTranscriptionJobs(FAILED) listed {len(listed)} entries for the failed job"
    assert listed[0].get("FailureReason") == _MISMATCH, (
        f"the listed FailureReason was {listed[0].get('FailureReason')!r}, expected {_MISMATCH!r}"
    )

    written = _transcripts(s3, bucket, "ok/")
    assert written == [f"ok/{good}.json"], (
        f"the completed job wrote {written!r} under ok/, expected its one transcript"
    )
    stray = _transcripts(s3, bucket, "bad/")
    assert stray == [], f"the failed job wrote transcripts under bad/: {stray!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
