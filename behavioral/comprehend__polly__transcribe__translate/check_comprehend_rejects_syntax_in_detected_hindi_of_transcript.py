"""comprehend-rejects-syntax-in-detected-hindi-of-transcript."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "comprehend-rejects-syntax-in-detected-hindi-of-transcript"
GROUP = "speech-translation-chain"
SERVICES = ["comprehend", "polly", "s3", "transcribe", "translate"]

SENTENCES = (
    "The young farmer carries fresh milk to the market every morning.",
    "Four children read quiet books in the warm library.",
)
TEXT_CODE = "hi"
SPEECH_LOCALE = "hi-IN"
VOICE = "Kajal"
SYNTAX_REFUSAL = (
    "1 validation error detected: Value at 'languageCode' failed to satisfy constraint: "
    "Member must satisfy enum value set: [de, pt, en, it, fr, es]"
)
_NO_SUCH_JOB = "The requested job couldn't be found. Check the job name and try your request again."


def _refused(fn) -> tuple[str, str]:
    """The error code and message a call is refused with; acceptance raises with the reply."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got {answer!r}")


def _dominant_code(comprehend, text: str) -> str:
    langs = comprehend.detect_dominant_language(Text=text)["Languages"]
    assert langs, f"DetectDominantLanguage gave nothing for {text!r}"
    return max(langs, key=lambda item: item["Score"])["LanguageCode"]


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _wait_done(ctx, tx, name: str, cap_s: float) -> dict:
    """Poll until the job is COMPLETED or FAILED; past the budget, raise."""
    limit = time.monotonic() + _budget_s(ctx, cap_s)
    step = 2.0
    while True:
        job = tx.get_transcription_job(TranscriptionJobName=name)["TranscriptionJob"]
        if job["TranscriptionJobStatus"] in ("COMPLETED", "FAILED"):
            return job
        if time.monotonic() + step > limit:
            message = f"job still {job['TranscriptionJobStatus']!r} when its wait ran out"
            if _budget_spent(ctx):
                raise TimeoutError(message)
            raise AssertionError(message)
        time.sleep(step)
        step = min(step * 1.5, 10.0)


def _forget_job(ctx, tx, name: str) -> None:
    try:
        _wait_done(ctx, tx, name, 600.0)
        tx.delete_transcription_job(TranscriptionJobName=name)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err.get("Message")) != ("BadRequestException", _NO_SUCH_JOB):
            raise


def _remove_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for entry in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags(
    "axis:rejection",
    "cap:unclassified",
    "concern:data-plane",
    "concern:e2e",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """The language code Comprehend detects for a Hindi speech transcript, passed on to DetectSyntax, is
    refused there; the English back translation of the same transcript is accepted, its tokens numbered
    from one in order and each token's offsets slicing the text to that token.

    Reference: https://docs.aws.amazon.com/comprehend/latest/dg/supported-languages.html
    """
    translate = ctx.client("translate")
    comprehend = ctx.client("comprehend")
    polly = ctx.client("polly")
    tx = ctx.client("transcribe")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-hisyntax-").lower()[:63].rstrip("-")
    make = {"Bucket": bucket}
    # us-east-1 refuses a LocationConstraint; every other Region requires one.
    if ctx.region != "us-east-1":
        make["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**make)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    jobs = []
    for i, sentence in enumerate(SENTENCES):
        forth = translate.translate_text(
            Text=sentence, SourceLanguageCode="en", TargetLanguageCode=TEXT_CODE
        )
        assert forth["TargetLanguageCode"] == TEXT_CODE, (
            f"input {i}: target {forth['TargetLanguageCode']!r}"
        )
        hindi = forth["TranslatedText"]
        assert _dominant_code(comprehend, hindi) == TEXT_CODE, (
            f"input {i}: {hindi!r} not detected as hi"
        )
        spoken = polly.synthesize_speech(
            Text=hindi,
            VoiceId=VOICE,
            Engine="neural",
            LanguageCode=SPEECH_LOCALE,
            OutputFormat="mp3",
        )
        audio = spoken["AudioStream"].read()
        assert spoken["ContentType"] == "audio/mpeg" and audio, (
            f"input {i}: speech {spoken['ContentType']!r}"
        )
        s3.put_object(Bucket=bucket, Key=f"voice-{i}.mp3", Body=audio, ContentType="audio/mpeg")
        name = ctx.unique_name(f"sim2real-xsvc-hisyntax-{i}-")
        tx.start_transcription_job(
            TranscriptionJobName=name,
            LanguageCode=SPEECH_LOCALE,
            MediaFormat="mp3",
            Media={"MediaFileUri": f"s3://{bucket}/voice-{i}.mp3"},
            OutputBucketName=bucket,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(lambda n=name: _forget_job(ctx, tx, n))
        jobs.append(name)

    for i, name in enumerate(jobs):
        job = _wait_done(ctx, tx, name, 900.0)
        assert job["TranscriptionJobStatus"] == "COMPLETED", (
            f"input {i}: job ended {job['TranscriptionJobStatus']!r}: {job.get('FailureReason')!r}"
        )
        heard = json.loads(s3.get_object(Bucket=bucket, Key=f"{name}.json")["Body"].read())[
            "results"
        ]["transcripts"][0]["transcript"]
        assert heard.strip(), f"input {i}: empty transcript"
        detected = _dominant_code(comprehend, heard)
        assert detected == TEXT_CODE, f"input {i}: transcript {heard!r} detected as {detected!r}"

        code, message = _refused(
            lambda h=heard, c=detected: comprehend.detect_syntax(Text=h, LanguageCode=c)
        )
        assert code == "ValidationException", (
            f"input {i}: syntax refused with {code!r}: {message!r}"
        )
        assert message == SYNTAX_REFUSAL, f"input {i}: refusal message {message!r}"

        back = translate.translate_text(
            Text=heard, SourceLanguageCode=detected, TargetLanguageCode="en"
        )
        assert (back["SourceLanguageCode"], back["TargetLanguageCode"]) == (TEXT_CODE, "en"), (
            f"input {i}: back translation {back['SourceLanguageCode']!r}->{back['TargetLanguageCode']!r}"
        )
        english = back["TranslatedText"]
        assert _dominant_code(comprehend, english) == "en", (
            f"input {i}: {english!r} not detected as English"
        )
        tokens = comprehend.detect_syntax(Text=english, LanguageCode="en")["SyntaxTokens"]
        assert [t["TokenId"] for t in tokens] == list(range(1, len(tokens) + 1)), (
            f"input {i}: token ids {[t['TokenId'] for t in tokens]!r}"
        )
        bad = [
            (t["Text"], english[t["BeginOffset"] : t["EndOffset"]])
            for t in tokens
            if english[t["BeginOffset"] : t["EndOffset"]] != t["Text"]
        ]
        assert tokens and not bad, (
            f"input {i}: tokens whose offsets do not slice {english!r} to them: {bad!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
