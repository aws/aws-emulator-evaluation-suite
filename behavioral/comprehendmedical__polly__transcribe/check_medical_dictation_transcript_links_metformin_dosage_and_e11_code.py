"""medical-dictation-transcript-links-metformin-dosage-and-e11-code."""

from __future__ import annotations

import io
import json
import re
import time
import wave
from urllib.parse import unquote, urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "medical-dictation-transcript-links-metformin-dosage-and-e11-code"
GROUP = "pipeline"
SERVICES = ["comprehendmedical", "polly", "s3", "transcribe"]

_RATE = 16000
# Two separately synthesised phrases; only the spliced recording carries the whole sentence.
_PHRASES = (
    "Patient takes metformin 500 milligrams twice daily",
    "for type 2 diabetes.",
)
_GAP_S = 0.4


def _speech_pcm(polly, text: str) -> bytes:
    resp = polly.synthesize_speech(
        Text=text, OutputFormat="pcm", SampleRate=str(_RATE), VoiceId="Joanna", Engine="standard"
    )
    assert resp["ContentType"] == "audio/pcm", f"Polly PCM ContentType was {resp['ContentType']!r}"
    pcm = resp["AudioStream"].read()
    assert len(pcm) > _RATE and len(pcm) % 2 == 0, (
        f"Polly returned {len(pcm)} PCM bytes for {text!r}"
    )
    return pcm


def _wav(chunks: list[bytes]) -> bytes:
    silence = b"\x00\x00" * int(_RATE * _GAP_S)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(_RATE)
        w.writeframes(silence + silence.join(chunks) + silence)
    return buf.getvalue()


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _job(tx, name: str) -> dict:
    return tx.get_medical_transcription_job(MedicalTranscriptionJobName=name)[
        "MedicalTranscriptionJob"
    ]


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 45.0


def _until_done(ctx, tx, name: str, budget_s: float) -> dict:
    """Polls the job until COMPLETED or FAILED, raising when the budget runs out."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        job = _job(tx, name)
        if job["TranscriptionJobStatus"] in ("COMPLETED", "FAILED"):
            return job
        if time.monotonic() > deadline:
            note = f"medical transcription job still {job['TranscriptionJobStatus']!r} after {budget_s:.0f}s"
            if _budget_spent(ctx):
                raise TimeoutError(note)
            raise AssertionError(note)
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)


_GONE = "The requested job couldn't be found. Check the job name and try your request again."


def _gone(exc: ClientError) -> bool:
    err = exc.response["Error"]
    return (err["Code"], err.get("Message")) == ("BadRequestException", _GONE)


def _drop_job(ctx, tx, name: str, budget_s: float) -> None:
    """Waits for the job to leave QUEUED/IN_PROGRESS, deletes it and reads it absent."""
    try:
        _until_done(ctx, tx, name, budget_s)
        tx.delete_medical_transcription_job(MedicalTranscriptionJobName=name)
    except ClientError as exc:
        if not _gone(exc):
            raise
        return
    try:
        _job(tx, name)
    except ClientError as exc:
        if _gone(exc):
            return
        raise
    raise AssertionError("the deleted medical transcription job is still readable")


def _words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


def _budget_s(ctx, cap: float) -> float:
    """A poll's timeout: cap, bounded by the runner's remaining time less 40 s, never below 30 s."""
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 40.0))


@tags(
    "axis:happy-path",
    "cap:unclassified",
    "concern:data-plane",
    "concern:e2e",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Spliced Polly speech transcribed as a PRIMARYCARE dictation yields a transcript in which
    InferRxNorm links metformin to DOSAGE and FREQUENCY and InferICD10CM codes diabetes as E11.x,
    every offset indexing the transcript text.
    """
    polly = ctx.client("polly")
    s3 = ctx.client("s3")
    tx = ctx.client("transcribe")
    cm = ctx.client("comprehendmedical")

    audio = _wav([_speech_pcm(polly, p) for p in _PHRASES])

    bucket = ctx.unique_name("sim2real-xsvc-meddict-").lower()[:63].rstrip("-")
    create = {"Bucket": bucket}
    # us-east-1 refuses an explicit LocationConstraint; elsewhere it places the bucket in this Region.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="in/dictation.wav", Body=audio, ContentType="audio/wav")

    name = ctx.unique_name("sim2real-xsvc-meddict-")
    out_key = "out/dictation-transcript.json"
    tx.start_medical_transcription_job(
        MedicalTranscriptionJobName=name,
        LanguageCode="en-US",
        MediaFormat="wav",
        MediaSampleRateHertz=_RATE,
        Media={"MediaFileUri": f"s3://{bucket}/in/dictation.wav"},
        OutputBucketName=bucket,
        OutputKey=out_key,
        Specialty="PRIMARYCARE",
        Type="DICTATION",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _drop_job(ctx, tx, n, _budget_s(ctx, 300.0)))

    job = _until_done(ctx, tx, name, _budget_s(ctx, 600.0))
    assert job["TranscriptionJobStatus"] == "COMPLETED", (
        f"job ended {job['TranscriptionJobStatus']!r}: {job.get('FailureReason')!r}"
    )
    settings = (
        job["LanguageCode"],
        job["Specialty"],
        job["Type"],
        job["MediaFormat"],
        job["MediaSampleRateHertz"],
    )
    assert settings == ("en-US", "PRIMARYCARE", "DICTATION", "wav", _RATE), (
        f"job read back language/specialty/type/format/rate {settings!r}"
    )

    uri = urlparse(job["Transcript"]["TranscriptFileUri"])
    assert uri.scheme == "https" and unquote(uri.path).endswith(f"/{out_key}"), (
        f"TranscriptFileUri does not name the requested output key: {uri.scheme!r} {uri.path!r}"
    )
    doc = json.loads(s3.get_object(Bucket=bucket, Key=out_key)["Body"].read())
    assert doc["jobName"] == name, f"transcript document names job {doc['jobName']!r}"
    transcripts = doc["results"]["transcripts"]
    assert len(transcripts) == 1, f"expected one transcript, got {len(transcripts)}"
    transcript = transcripts[0]["transcript"]
    words = _words(transcript)
    for needed in ("metformin", "diabetes", "twice", "daily"):
        assert needed in words, f"{needed!r} missing from the transcript words {words!r}"

    rx = cm.infer_rx_norm(Text=transcript)["Entities"]
    meds = [e for e in rx if "metformin" in e["Text"].lower()]
    assert len(meds) == 1, f"expected one metformin entity, got {[e['Text'] for e in rx]!r}"
    med = meds[0]
    assert (med["Category"], med["Type"]) == ("MEDICATION", "GENERIC_NAME"), (
        f"metformin classified as {med['Category']!r}/{med['Type']!r}"
    )
    assert transcript[med["BeginOffset"] : med["EndOffset"]] == med["Text"], (
        f"entity offsets {med['BeginOffset']}..{med['EndOffset']} do not index {med['Text']!r}"
    )
    attr_types = {a["Type"] for a in med["Attributes"]}
    assert {"DOSAGE", "FREQUENCY"} <= attr_types, (
        f"metformin attribute types were {sorted(attr_types)!r}"
    )
    for a in med["Attributes"]:
        assert transcript[a["BeginOffset"] : a["EndOffset"]] == a["Text"], (
            f"{a['Type']} offsets {a['BeginOffset']}..{a['EndOffset']} do not index {a['Text']!r}"
        )
    # How the model splits "twice daily" into FREQUENCY spans varies; their words together hold it.
    freqs = [a["Text"] for a in med["Attributes"] if a["Type"] == "FREQUENCY"]
    freq_words = {w for text in freqs for w in _words(text)}
    assert freq_words >= {"twice", "daily"}, f"FREQUENCY texts were {freqs!r}"
    doses = [a["Text"] for a in med["Attributes"] if a["Type"] == "DOSAGE"]
    assert any(re.search(r"(?<!\d)500(?!\d)", text) for text in doses), (
        f"no DOSAGE text holds the number 500: {doses!r}"
    )
    assert any("metformin" in c["Description"].lower() for c in med["RxNormConcepts"]), (
        f"no RxNorm concept describes metformin: {[c['Description'] for c in med['RxNormConcepts']]!r}"
    )

    icd = cm.infer_icd10_cm(Text=transcript)["Entities"]
    conds = [e for e in icd if "diabetes" in e["Text"].lower()]
    assert len(conds) == 1, f"expected one diabetes entity, got {[e['Text'] for e in icd]!r}"
    cond = conds[0]
    assert (cond["Category"], cond["Type"]) == ("MEDICAL_CONDITION", "DX_NAME"), (
        f"diabetes classified as {cond['Category']!r}/{cond['Type']!r}"
    )
    assert transcript[cond["BeginOffset"] : cond["EndOffset"]] == cond["Text"], (
        f"condition offsets {cond['BeginOffset']}..{cond['EndOffset']} do not index {cond['Text']!r}"
    )
    codes = [c["Code"] for c in cond["ICD10CMConcepts"]]
    assert any(c.startswith("E11") for c in codes[:3]), (
        f"no E11 (type 2 diabetes) code among the top three ICD-10-CM codes {codes!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
