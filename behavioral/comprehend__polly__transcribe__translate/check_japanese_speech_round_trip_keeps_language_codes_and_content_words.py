"""japanese-speech-round-trip-keeps-language-codes-and-content-words."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "japanese-speech-round-trip-keeps-language-codes-and-content-words"
GROUP = "speech-translation-chain"
SERVICES = ["comprehend", "polly", "s3", "transcribe", "translate"]

TEXT_CODE = "ja"
SPEECH_LOCALE = "ja-JP"
VOICE = "Takumi"
# Share of all the source sentences' content words, pooled, found again in the final English texts.
MIN_RECALL = 0.8
# Share of one sentence's content words its final English text must keep.
MIN_SENTENCE_RECALL = 0.5

SENTENCES = (
    "The green apple is on the kitchen table.",
    "My sister has three small dogs and seven black cats.",
    "We drink cold water after a long walk in the garden.",
    "The library opens at nine in the morning and closes at six.",
)

_STOPWORDS = frozenset(
    "a an the is are was were be been am on in at of and or after before to into my our your "
    "we you they it its this that these those has have had do does did o clock".split()
)
_NUMBER_WORDS = {
    "0": "zero",
    "1": "one",
    "2": "two",
    "3": "three",
    "4": "four",
    "5": "five",
    "6": "six",
    "7": "seven",
    "8": "eight",
    "9": "nine",
    "10": "ten",
    "11": "eleven",
    "12": "twelve",
}
# Words a back translation picks for the same meaning, mapped to the source sentence's word.
_SYNONYMS = {
    "little": "small",
    "tiny": "small",
    "stroll": "walk",
    "strolls": "walk",
    "strolling": "walk",
    "shut": "close",
    "shuts": "close",
    "drank": "drink",
    "cool": "cold",
    "lengthy": "long",
    "elderly": "old",
    "aged": "old",
}
# "9 a.m." carries the morning of "nine in the morning".
_MORNING = re.compile(r"(?<=\d)\s?a\.?\s?m\b\.?|\ba\.\s?m\.")


def _stem(token: str) -> str:
    """Drop one inflection (-ies as y, -ing, -ed, -es, -s), then a final e or y, so word forms
    compare equal."""
    if token.endswith("ies") and len(token) > 4:
        token = token[:-3] + "y"
    for suffix in ("ing", "ed", "es", "s"):
        if token.endswith(suffix) and len(token) - len(suffix) >= 3:
            token = token[: -len(suffix)]
            break
    if token.endswith(("e", "y")) and len(token) > 3:
        token = token[:-1]
    return token


def _content_words(text: str) -> set[str]:
    """Lower case, punctuation stripped, a.m. as morning, digits as number words, synonyms mapped to
    the source word, stopwords dropped and each word stemmed."""
    words = set()
    for token in re.findall(r"[a-z0-9]+", _MORNING.sub(" morning ", text.lower())):
        if token.isdigit():
            token = _NUMBER_WORDS.get(str(int(token)), token)
        token = _SYNONYMS.get(token, token)
        if token in _STOPWORDS:
            continue
        words.add(_stem(token))
    return words


def _dominant(comprehend, text: str) -> str:
    langs = comprehend.detect_dominant_language(Text=text)["Languages"]
    assert langs, f"DetectDominantLanguage returned no language for {text!r}"
    return max(langs, key=lambda item: item["Score"])["LanguageCode"]


def _jobs_by_status(tx, prefix: str) -> dict[str, str]:
    found = {}
    token = None
    while True:
        kwargs = {"JobNameContains": prefix, "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = tx.list_transcription_jobs(**kwargs)
        for job in page["TranscriptionJobSummaries"]:
            found[job["TranscriptionJobName"]] = job["TranscriptionJobStatus"]
        token = page.get("NextToken")
        if not token:
            return found


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _await_jobs(ctx, tx, prefix: str, names: list[str]) -> None:
    """Poll the job listing until every named job is COMPLETED or FAILED, raising at the deadline."""
    deadline = time.monotonic() + _budget_s(ctx, 900.0)
    delay = 2.0
    while True:
        status = _jobs_by_status(tx, prefix)
        pending = [n for n in names if status.get(n) not in ("COMPLETED", "FAILED")]
        if not pending:
            return
        if time.monotonic() + delay > deadline:
            message = f"transcription jobs not finished: { {n: status.get(n) for n in pending}!r}"
            if _budget_spent(ctx):
                raise TimeoutError(message)
            raise AssertionError(message)
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


_MISSING_JOB = "The requested job couldn't be found. Check the job name and try your request again."


def _job_absent(exc: ClientError) -> bool:
    """Transcribe answers an unknown job name with BadRequestException and this message."""
    err = exc.response["Error"]
    return (err["Code"], err.get("Message")) == ("BadRequestException", _MISSING_JOB)


def _drop_job(ctx, tx, name: str) -> None:
    """Wait for the job to leave QUEUED/IN_PROGRESS, then delete it."""
    deadline = time.monotonic() + _budget_s(ctx, 600.0)
    while True:
        try:
            status = tx.get_transcription_job(TranscriptionJobName=name)["TranscriptionJob"][
                "TranscriptionJobStatus"
            ]
        except ClientError as exc:
            if _job_absent(exc):
                return
            raise
        if status in ("COMPLETED", "FAILED"):
            break
        if time.monotonic() > deadline:
            message = f"transcription job still {status} at cleanup"
            if _budget_spent(ctx):
                raise TimeoutError(message)
            raise AssertionError(message)
        time.sleep(2.0)
    try:
        tx.delete_transcription_job(TranscriptionJobName=name)
    except ClientError as exc:
        if not _job_absent(exc):
            raise


def _drop_bucket(s3, bucket: str) -> None:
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
    """English text translated to Japanese is detected as Japanese; its Polly speech, transcribed by a job that
    reports ja-JP, translates back to English that is detected as English and keeps its content words.

    Reference: https://docs.aws.amazon.com/transcribe/latest/dg/supported-languages.html
    Reference: https://docs.aws.amazon.com/translate/latest/dg/what-is-languages.html
    """
    translate = ctx.client("translate")
    comprehend = ctx.client("comprehend")
    polly = ctx.client("polly")
    tx = ctx.client("transcribe")
    s3 = ctx.client("s3")

    voices = polly.describe_voices(
        LanguageCode=SPEECH_LOCALE, Engine="neural", IncludeAdditionalLanguageCodes=True
    )["Voices"]
    assert VOICE in {v["Id"] for v in voices}, (
        f"neural voices for {SPEECH_LOCALE} were {sorted(v['Id'] for v in voices)!r}, missing {VOICE!r}"
    )

    bucket = ctx.unique_name("sim2real-xsvc-speech-").lower()[:63].rstrip("-")
    create = {"Bucket": bucket}
    # us-east-1 refuses a LocationConstraint; every other Region requires one.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    prefix = ctx.unique_name("sim2real-xsvc-ja-")
    jobs = []
    for i, sentence in enumerate(SENTENCES):
        out = translate.translate_text(
            Text=sentence, SourceLanguageCode="en", TargetLanguageCode=TEXT_CODE
        )
        assert (out["SourceLanguageCode"], out["TargetLanguageCode"]) == ("en", TEXT_CODE), (
            f"input {i}: translation reported {out['SourceLanguageCode']!r}->{out['TargetLanguageCode']!r}"
        )
        foreign = out["TranslatedText"]
        assert foreign.strip() and foreign != sentence, f"input {i}: translation was {foreign!r}"
        detected = _dominant(comprehend, foreign)
        assert detected == TEXT_CODE, (
            f"input {i}: {foreign!r} was detected as {detected!r}, not {TEXT_CODE!r}"
        )

        speech = polly.synthesize_speech(
            Text=foreign,
            VoiceId=VOICE,
            Engine="neural",
            LanguageCode=SPEECH_LOCALE,
            OutputFormat="mp3",
        )
        audio = speech["AudioStream"].read()
        assert speech["ContentType"] == "audio/mpeg", (
            f"input {i}: audio type {speech['ContentType']!r}"
        )
        assert speech["RequestCharacters"] == len(foreign), (
            f"input {i}: {speech['RequestCharacters']!r} characters billed for {len(foreign)} sent"
        )
        assert audio, f"input {i}: speech for {foreign!r} was empty"
        key = f"speech-{i}.mp3"
        s3.put_object(Bucket=bucket, Key=key, Body=audio, ContentType="audio/mpeg")

        name = f"{prefix}-{i}"
        tx.start_transcription_job(
            TranscriptionJobName=name,
            LanguageCode=SPEECH_LOCALE,
            MediaFormat="mp3",
            Media={"MediaFileUri": f"s3://{bucket}/{key}"},
            OutputBucketName=bucket,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(lambda n=name: _drop_job(ctx, tx, n))
        jobs.append((name, sentence, foreign, out["TargetLanguageCode"]))

    _await_jobs(ctx, tx, prefix, [j[0] for j in jobs])

    recall = []
    for i, (name, sentence, foreign, source_code) in enumerate(jobs):
        job = tx.get_transcription_job(TranscriptionJobName=name)["TranscriptionJob"]
        assert job["TranscriptionJobStatus"] == "COMPLETED", (
            f"input {i}: job ended {job['TranscriptionJobStatus']!r}: {job.get('FailureReason')!r}"
        )
        assert (job["LanguageCode"], job["MediaFormat"]) == (SPEECH_LOCALE, "mp3"), (
            f"input {i}: job reports language {job['LanguageCode']!r}, format {job['MediaFormat']!r}"
        )
        body = json.loads(s3.get_object(Bucket=bucket, Key=f"{name}.json")["Body"].read())
        assert (body["jobName"], body["status"]) == (name, "COMPLETED"), (
            f"input {i}: transcript file names job {body.get('jobName')!r} with status {body.get('status')!r}"
        )
        heard = body["results"]["transcripts"][0]["transcript"]
        assert heard.strip(), f"input {i}: empty transcript for speech of {foreign!r}"

        back = translate.translate_text(
            Text=heard, SourceLanguageCode=source_code, TargetLanguageCode="en"
        )
        assert (back["SourceLanguageCode"], back["TargetLanguageCode"]) == (TEXT_CODE, "en"), (
            f"input {i}: back translation reported {back['SourceLanguageCode']!r}->{back['TargetLanguageCode']!r}"
        )
        final = back["TranslatedText"]
        detected = _dominant(comprehend, final)
        assert detected == "en", f"input {i}: final text {final!r} was detected as {detected!r}"

        want = _content_words(sentence)
        got = _content_words(final)
        recall.append((i, len(want & got), len(want), sorted(want - got), heard, final))

    weak = [r for r in recall if r[1] / r[2] < MIN_SENTENCE_RECALL]
    assert not weak, (
        f"inputs keeping under {MIN_SENTENCE_RECALL} of their content words "
        f"(input, kept, of, missing, heard, final): {weak!r}"
    )
    pooled = sum(r[1] for r in recall) / sum(r[2] for r in recall)
    assert pooled >= MIN_RECALL, (
        f"pooled content-word recall {pooled:.3f} < {MIN_RECALL} (input, kept, of, missing, heard, final): {recall!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
