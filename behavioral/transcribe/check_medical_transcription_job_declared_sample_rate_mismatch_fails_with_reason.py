"""medical-transcription-job-declared-sample-rate-mismatch-fails-with-reason."""
from __future__ import annotations

import array
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "medical-transcription-job-declared-sample-rate-mismatch-fails-with-reason"
GROUP = "job-failure"
SERVICES = ["transcribe"]

_HZ = 16000
_MISSING = "The requested job couldn't be found. Check the job name and try your request again."
_REASON = "The specified sample rate does not match the detected sample rate."


def _riff(samples: array.array, rate: int) -> bytes:
    """Mono 16-bit little-endian PCM samples wrapped in a WAVE container."""
    pcm = samples.tobytes()
    header = (
        b"RIFF" + (36 + len(pcm)).to_bytes(4, "little") + b"WAVEfmt "
        + (16).to_bytes(4, "little") + (1).to_bytes(2, "little") + (1).to_bytes(2, "little")
        + rate.to_bytes(4, "little") + (rate * 2).to_bytes(4, "little")
        + (2).to_bytes(2, "little") + (16).to_bytes(2, "little")
        + b"data" + len(pcm).to_bytes(4, "little")
    )
    return header + pcm


def _square_wave(rate: int, seconds: int) -> array.array:
    """A low-level 250 Hz square wave, enough signal for the detector to read a rate."""
    period = rate // 250
    return array.array("h", (1500 if (i % period) < period // 2 else -1500 for i in range(rate * seconds)))


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for obj in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"], VersionId=obj["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _job(tx, name: str) -> dict:
    return tx.get_medical_transcription_job(MedicalTranscriptionJobName=name)["MedicalTranscriptionJob"]


def _remove_job(tx, name: str) -> None:
    """Wait (bounded) for the job to leave QUEUED/IN_PROGRESS, then delete it."""
    stop_at = time.monotonic() + 240
    wait = 2.0
    while True:
        try:
            status = _job(tx, name)["TranscriptionJobStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "BadRequestException" and (
                exc.response["Error"].get("Message") == _MISSING
            ):
                return
            raise
        if status in ("COMPLETED", "FAILED"):
            tx.delete_medical_transcription_job(MedicalTranscriptionJobName=name)
            return
        if time.monotonic() > stop_at:
            raise AssertionError(f"medical job {name} still {status} when teardown gave up")
        time.sleep(wait)
        wait = min(wait * 1.5, 10.0)


def _await_terminal(ctx, tx, pending: list[str]) -> dict:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    stop_at = time.monotonic() + max(30.0, left - 90.0)
    ended: dict = {}
    wait = 2.0
    while len(ended) < len(pending):
        for name in pending:
            if name in ended:
                continue
            job = _job(tx, name)
            if job["TranscriptionJobStatus"] in ("COMPLETED", "FAILED"):
                ended[name] = job
        if len(ended) == len(pending):
            break
        if time.monotonic() > stop_at:
            raise AssertionError(f"medical jobs not finished in time: {[n for n in pending if n not in ended]!r}")
        time.sleep(wait)
        wait = min(wait * 1.5, 10.0)
    return ended


def _json_objects(s3, bucket: str, prefix: str) -> list[str]:
    """Transcript documents under ``prefix``, leaving out the job's write-access probe file."""
    out = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out += [o["Key"] for o in page.get("Contents", []) if o["Key"].endswith(".json")]
    return sorted(out)


def _failed_rows(tx, name: str) -> list[dict]:
    """Summaries the FAILED listing holds for ``name``, polled for up to a minute until it appears."""
    until = time.monotonic() + 60
    while True:
        page = tx.list_medical_transcription_jobs(Status="FAILED", JobNameContains=name)
        mine = [r for r in page["MedicalTranscriptionJobSummaries"] if r["MedicalTranscriptionJobName"] == name]
        if mine or time.monotonic() > until:
            return mine
        time.sleep(2)


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A medical dictation job declaring 32000 Hz for 16000 Hz audio ends FAILED with its FailureReason and
    no transcript, while the same audio declared at 16000 Hz completes and writes its transcript.

    Reference: https://docs.aws.amazon.com/transcribe/latest/APIReference/API_MedicalTranscriptionJob.html
    """
    tx = ctx.client("transcribe")
    s3 = ctx.client("s3")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-medrate-").lower().rstrip("-")
    params = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region; not a Region pin.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _empty_bucket_then_delete(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": labels})
    s3.put_object(Bucket=bucket, Key="in/dictation.wav", Body=_riff(_square_wave(_HZ, 2), _HZ))

    right = ctx.unique_name("sim2real-medrate-match-")
    wrong = ctx.unique_name("sim2real-medrate-off-")
    for job_name, declared, prefix in ((right, _HZ, "match/"), (wrong, _HZ * 2, "off/")):
        resp = tx.start_medical_transcription_job(
            MedicalTranscriptionJobName=job_name, LanguageCode="en-US", MediaFormat="wav",
            MediaSampleRateHertz=declared, Media={"MediaFileUri": f"s3://{bucket}/in/dictation.wav"},
            OutputBucketName=bucket, OutputKey=prefix, Specialty="PRIMARYCARE", Type="DICTATION",
            Tags=labels,
        )["MedicalTranscriptionJob"]
        ctx.on_cleanup(lambda n=job_name: _remove_job(tx, n))
        assert resp["MedicalTranscriptionJobName"] == job_name, (
            f"start answered for {resp.get('MedicalTranscriptionJobName')!r}, not the job it was sent"
        )

    ended = _await_terminal(ctx, tx, [right, wrong])
    control, broken = ended[right], ended[wrong]
    assert control["TranscriptionJobStatus"] == "COMPLETED", (
        f"the 16000 Hz job ended {control['TranscriptionJobStatus']!r}: {control.get('FailureReason')!r}"
    )
    assert broken["TranscriptionJobStatus"] == "FAILED", (
        f"the 32000 Hz job ended {broken['TranscriptionJobStatus']!r}, expected FAILED"
    )
    assert broken.get("FailureReason") == _REASON, (
        f"FailureReason {broken.get('FailureReason')!r} != {_REASON!r}"
    )
    assert broken.get("MediaSampleRateHertz") == _HZ * 2, (
        f"the failed job reports MediaSampleRateHertz {broken.get('MediaSampleRateHertz')!r}, sent {_HZ * 2}"
    )

    mine = _failed_rows(tx, wrong)
    assert [r.get("FailureReason") for r in mine] == [_REASON], (
        f"ListMedicalTranscriptionJobs(FAILED) gave reasons {[r.get('FailureReason') for r in mine]!r}"
    )

    produced = _json_objects(s3, bucket, "match/")
    assert len(produced) == 1 and produced[0].endswith(f"/{right}.json"), (
        f"the completed job left transcripts {produced!r} under match/, expected one named for the job"
    )
    leaked = _json_objects(s3, bucket, "off/")
    assert leaked == [], f"the failed job left transcripts under off/: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
