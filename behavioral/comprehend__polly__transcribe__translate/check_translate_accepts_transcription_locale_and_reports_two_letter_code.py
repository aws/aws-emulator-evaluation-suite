"""translate-accepts-transcription-locale-and-reports-two-letter-code."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "translate-accepts-transcription-locale-and-reports-two-letter-code"
GROUP = "speech-translation-chain"
SERVICES = ["comprehend", "polly", "s3", "transcribe", "translate"]

SENTENCE = "The old man reads a red book in the garden."
# (Translate code, Transcribe and Polly locale, neural voice)
LANGUAGES = (
    ("es", "es-ES", "Lucia"),
    ("de", "de-DE", "Vicki"),
    ("fr", "fr-FR", "Lea"),
    ("ja", "ja-JP", "Takumi"),
    ("hi", "hi-IN", "Kajal"),
)
# Share of the sentence's content words, pooled over every language, the final English texts keep.
MIN_RECALL = 0.6
# Share of the sentence's content words one language's final English text must keep.
MIN_LANGUAGE_RECALL = 0.5
_GLUE = frozenset("a an the in on at of to and is are every".split())
# Words a back translation picks for the same meaning, mapped to the sentence's word.
_SYNONYMS = {
    "elderly": "old",
    "aged": "old",
    "older": "old",
    "person": "man",
    "gentleman": "man",
    "grandfather": "man",
    "reading": "read",
    "reads": "read",
    "novel": "book",
    "yard": "garden",
}

_UNKNOWN_JOB = "The requested job couldn't be found. Check the job name and try your request again."


def _keywords(text: str) -> set[str]:
    """Words lower-cased with punctuation gone, glue words removed, synonyms and the -ing and -s forms
    mapped to the sentence's word, and a plural s trimmed from long words."""
    found = set()
    for w in re.findall(r"[a-z0-9]+", text.lower()):
        w = _SYNONYMS.get(w, w)
        if w not in _GLUE:
            found.add(w[:-1] if len(w) > 3 and w.endswith("s") else w)
    return found


def _language_of(comprehend, text: str) -> str:
    ranked = comprehend.detect_dominant_language(Text=text)["Languages"]
    assert ranked, f"DetectDominantLanguage found nothing in {text!r}"
    return max(ranked, key=lambda item: item["Score"])["LanguageCode"]


def _get_job(tx, name: str) -> dict:
    return tx.get_transcription_job(TranscriptionJobName=name)["TranscriptionJob"]


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _all_settled(ctx, tx, names: list[str], cap_s: float) -> dict[str, dict]:
    """Each job once COMPLETED or FAILED, read with a backoff; raises past the budget."""
    stop = time.monotonic() + _budget_s(ctx, cap_s)
    wait = 2.0
    done: dict[str, dict] = {}
    while True:
        for name in names:
            if name not in done:
                job = _get_job(tx, name)
                if job["TranscriptionJobStatus"] in ("COMPLETED", "FAILED"):
                    done[name] = job
        if len(done) == len(names):
            return done
        if time.monotonic() + wait > stop:
            message = f"jobs {sorted(set(names) - set(done))!r} unfinished when the wait ran out"
            if _budget_spent(ctx):
                raise TimeoutError(message)
            raise AssertionError(message)
        time.sleep(wait)
        wait = min(wait * 1.5, 10.0)


def _delete_job(ctx, tx, name: str) -> None:
    try:
        _all_settled(ctx, tx, [name], 600.0)
        tx.delete_transcription_job(TranscriptionJobName=name)
    except ClientError as exc:
        # Transcribe reports an unknown job name as BadRequestException with this message.
        if (exc.response["Error"]["Code"], exc.response["Error"].get("Message")) != (
            "BadRequestException",
            _UNKNOWN_JOB,
        ):
            raise


def _delete_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags(
    "axis:happy-path",
    "cap:unclassified",
    "concern:data-plane",
    "concern:e2e",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Translate takes a speech locale (es-ES, de-DE, fr-FR, ja-JP, hi-IN) as TargetLanguageCode and, as the
    locale a transcription job reports, as SourceLanguageCode, reporting the two-letter code each time;
    the English texts it returns keep the sentence's content words.

    Reference: https://docs.aws.amazon.com/translate/latest/dg/what-is-languages.html
    """
    translate = ctx.client("translate")
    comprehend = ctx.client("comprehend")
    polly = ctx.client("polly")
    tx = ctx.client("transcribe")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-mtloc-").lower()[:63].rstrip("-")
    args = {"Bucket": bucket}
    # us-east-1 refuses a LocationConstraint; every other Region requires one.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    prefix = ctx.unique_name("sim2real-xsvc-mtloc-")
    started = []
    for code, locale, voice in LANGUAGES:
        ahead = translate.translate_text(
            Text=SENTENCE, SourceLanguageCode="en", TargetLanguageCode=locale
        )
        assert (ahead["SourceLanguageCode"], ahead["TargetLanguageCode"]) == ("en", code), (
            f"{code}: target {locale!r} reported as {ahead['SourceLanguageCode']!r}->{ahead['TargetLanguageCode']!r}"
        )
        foreign = ahead["TranslatedText"]
        found = _language_of(comprehend, foreign)
        assert found == code, f"{code}: {foreign!r} detected as {found!r}"
        audio = polly.synthesize_speech(
            Text=foreign, VoiceId=voice, Engine="neural", LanguageCode=locale, OutputFormat="mp3"
        )["AudioStream"].read()
        assert audio, f"{code}: Polly returned no audio for {foreign!r}"
        key = f"{code}.mp3"
        s3.put_object(Bucket=bucket, Key=key, Body=audio, ContentType="audio/mpeg")
        name = f"{prefix}-{code}"
        tx.start_transcription_job(
            TranscriptionJobName=name,
            LanguageCode=locale,
            MediaFormat="mp3",
            Media={"MediaFileUri": f"s3://{bucket}/{key}"},
            OutputBucketName=bucket,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(lambda n=name: _delete_job(ctx, tx, n))
        started.append((name, code, locale))

    jobs = _all_settled(ctx, tx, [s[0] for s in started], 900.0)
    want = _keywords(SENTENCE)
    kept = []
    for name, code, _locale in started:
        job = jobs[name]
        assert job["TranscriptionJobStatus"] == "COMPLETED", (
            f"{code}: job ended {job['TranscriptionJobStatus']!r}: {job.get('FailureReason')!r}"
        )
        reported = job["LanguageCode"]
        transcript = json.loads(s3.get_object(Bucket=bucket, Key=f"{name}.json")["Body"].read())
        heard = transcript["results"]["transcripts"][0]["transcript"]
        assert heard.strip(), f"{code}: empty transcript"

        back = translate.translate_text(
            Text=heard, SourceLanguageCode=reported, TargetLanguageCode="en"
        )
        assert (back["SourceLanguageCode"], back["TargetLanguageCode"]) == (code, "en"), (
            f"{code}: source {reported!r} reported as {back['SourceLanguageCode']!r}->{back['TargetLanguageCode']!r}"
        )
        final = back["TranslatedText"]
        found = _language_of(comprehend, final)
        assert found == "en", f"{code}: back translation {final!r} detected as {found!r}"
        got = _keywords(final)
        kept.append((code, len(want & got), sorted(want - got), heard, final))

    weak = [k for k in kept if k[1] / len(want) < MIN_LANGUAGE_RECALL]
    assert not weak, (
        f"languages keeping under {MIN_LANGUAGE_RECALL} of the content words "
        f"(language, kept, missing, heard, final): {weak!r}"
    )
    share = sum(k[1] for k in kept) / (len(want) * len(kept))
    assert share >= MIN_RECALL, (
        f"pooled recall {share:.3f} < {MIN_RECALL} (language, kept, missing, heard, final): {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
