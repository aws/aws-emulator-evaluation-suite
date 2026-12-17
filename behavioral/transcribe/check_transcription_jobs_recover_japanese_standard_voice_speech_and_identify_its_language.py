"""transcription-jobs-recover-japanese-standard-voice-speech-and-identify-its-language."""

from __future__ import annotations

import json
import struct
import time
import unicodedata

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transcription-jobs-recover-japanese-standard-voice-speech-and-identify-its-language"
GROUP = "data-plane"
SERVICES = ["polly", "s3", "transcribe"]

LANGUAGE = "ja-JP"
VOICE = "Takumi"
ENGINE = "standard"
SAMPLE_RATE = 16000
# Every language the identification jobs may choose from; the spoken one must win.
CANDIDATES = ["en-US", "es-US", "de-DE", "ja-JP"]
# Lowest mean, over all transcripts, of the share of each sentence's content words recovered.
THRESHOLD = 0.8
# Lowest share of its sentence's content words any one transcript may recover.
FLOOR = 0.5
SENTENCES = [
    "家の裏の庭はとても緑です。",
    "会議の前に窓を開けてください。",
    "子供たちは動物の本を読むのが好きです。",
    "電車は毎朝駅を出発します。",
    "私たちは小さな台所で一緒に夕食を作りました。",
    "兄は猫を三匹と犬を七匹飼っています。",
    "この橋は広くて静かな川を渡ります。",
    "図書館は祝日には早く閉まります。",
]
NUMBER_WORDS = {
    "一": "1",
    "二": "2",
    "三": "3",
    "四": "4",
    "五": "5",
    "六": "6",
    "七": "7",
    "八": "8",
    "九": "9",
    "十": "10",
}
# Content words of each sentence, each with its kanji and kana spellings, so a transcript that
# writes a word in another script still recovers it; numerals fold to digits before comparing.
CONTENT_WORDS = [
    [("家", "いえ"), ("裏", "うら"), ("庭", "にわ"), ("とても",), ("緑", "みどり")],
    [("会議", "かいぎ"), ("前", "まえ"), ("窓", "まど"), ("開け", "あけ"), ("ください", "下さい")],
    [
        ("子供", "子ども", "こども"),
        ("動物", "どうぶつ"),
        ("本", "ほん"),
        ("読む", "よむ"),
        ("好き", "すき"),
    ],
    [("電車", "でんしゃ"), ("毎朝", "まいあさ"), ("駅", "えき"), ("出発", "しゅっぱつ")],
    [
        ("私たち", "わたしたち", "私達"),
        ("小さな", "ちいさな"),
        ("台所", "だいどころ"),
        ("一緒", "いっしょ"),
        ("夕食", "ゆうしょく"),
        ("作り", "つくり"),
    ],
    [
        ("兄", "あに"),
        ("猫", "ねこ"),
        ("三匹", "さんびき"),
        ("犬", "いぬ"),
        ("七匹", "ななひき", "しちひき"),
        ("飼って", "かって"),
    ],
    [("橋", "はし"), ("広く", "ひろく"), ("静か", "しずか"), ("川", "かわ"), ("渡り", "わたり")],
    [("図書館", "としょかん"), ("祝日", "しゅくじつ"), ("早く", "はやく"), ("閉まり", "しまり")],
]
NOT_FOUND = "The requested job couldn't be found. Check the job name and try your request again."


def _wav(pcm: bytes) -> bytes:
    """A 16-bit mono RIFF/WAVE container around raw little-endian PCM samples."""
    header = b"RIFF" + struct.pack("<I", 36 + len(pcm)) + b"WAVE"
    header += b"fmt " + struct.pack("<IHHIIHH", 16, 1, 1, SAMPLE_RATE, SAMPLE_RATE * 2, 2, 16)
    return header + b"data" + struct.pack("<I", len(pcm)) + pcm


def _units(text: str) -> list:
    """Characters with punctuation and spaces dropped, katakana folded to hiragana and numerals read
    as digits, since Japanese writes no word boundaries."""
    out = []
    for c in unicodedata.normalize("NFKC", text):
        if c.isspace() or unicodedata.category(c).startswith("P"):
            continue
        if "\u30a1" <= c <= "\u30f6":
            c = chr(ord(c) - 0x60)
        out.append(NUMBER_WORDS.get(c, c))
    return out


def _recovery(item: int, heard: str) -> float:
    """Share of the sentence's content words the transcript holds in any of their spellings."""
    folded = "".join(_units(heard))
    words = CONTENT_WORDS[item]
    hit = sum(1 for forms in words if any("".join(_units(f)) in folded for f in forms))
    return hit / len(words)


def _delete_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _delete_job(tx, name: str) -> None:
    """Delete a job once it is terminal; a job still running cannot be deleted."""
    deadline = time.monotonic() + 40
    while True:
        try:
            status = tx.get_transcription_job(TranscriptionJobName=name)["TranscriptionJob"][
                "TranscriptionJobStatus"
            ]
        except ClientError as exc:
            if _not_found(exc):
                return
            raise
        if status in ("COMPLETED", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    try:
        tx.delete_transcription_job(TranscriptionJobName=name)
    except ClientError as exc:
        if not _not_found(exc):
            raise


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 90 s, never below 30 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 90.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 95.0


def _not_found(exc: ClientError) -> bool:
    err = exc.response["Error"]
    return (err["Code"], err.get("Message")) == ("BadRequestException", NOT_FOUND)


def _terminal_jobs(ctx, tx, prefix: str, names: list, budget_s: float) -> dict:
    """Poll the job listing until every named job is COMPLETED or FAILED."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        seen = {}
        page = {"JobNameContains": prefix, "MaxResults": 100}
        while True:
            resp = tx.list_transcription_jobs(**page)
            for job in resp["TranscriptionJobSummaries"]:
                seen[job["TranscriptionJobName"]] = job
            if not resp.get("NextToken"):
                break
            page["NextToken"] = resp["NextToken"]
        done = [
            n
            for n in names
            if seen.get(n, {}).get("TranscriptionJobStatus") in ("COMPLETED", "FAILED")
        ]
        if len(done) == len(names):
            return seen
        if time.monotonic() > deadline:
            pending = {
                n: seen.get(n, {}).get("TranscriptionJobStatus") for n in names if n not in done
            }
            note = f"{len(pending)} job(s) not terminal within {budget_s:.0f}s: {pending!r}"
            if _budget_spent(ctx):
                raise TimeoutError(note)
            raise AssertionError(note)
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Jobs over eight Japanese standard Polly sentences complete with ja-JP set or identified, and
    transcripts recover a mean of 80% (each 50%) of the content words, a word counting in its kanji
    or kana spelling with katakana read as hiragana and numerals as digits.
    """
    polly = ctx.client("polly")
    s3 = ctx.client("s3")
    tx = ctx.client("transcribe")

    bucket = ctx.unique_name("sim2real-asr-").lower()[:63].rstrip("-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _delete_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    for i, text in enumerate(SENTENCES):
        pcm = polly.synthesize_speech(
            Text=text,
            VoiceId=VOICE,
            Engine=ENGINE,
            LanguageCode=LANGUAGE,
            OutputFormat="pcm",
            SampleRate=str(SAMPLE_RATE),
        )["AudioStream"].read()
        assert len(pcm) > SAMPLE_RATE and len(pcm) % 2 == 0, f"item {i}: {len(pcm)} PCM bytes"
        s3.put_object(Bucket=bucket, Key=f"in/{i}.wav", Body=_wav(pcm), ContentType="audio/wav")

    prefix = ctx.unique_name("sim2real-asr-")
    names = []
    for i in range(len(SENTENCES)):
        for mode in ("lc", "id"):
            name = f"{prefix}-{i}-{mode}"
            request = {
                "TranscriptionJobName": name,
                "Media": {"MediaFileUri": f"s3://{bucket}/in/{i}.wav"},
                "MediaFormat": "wav",
                "OutputBucketName": bucket,
                "OutputKey": f"out/{i}-{mode}.json",
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            }
            if mode == "lc":
                request["LanguageCode"] = LANGUAGE
            else:
                request["IdentifyLanguage"] = True
                request["LanguageOptions"] = CANDIDATES
            tx.start_transcription_job(**request)
            ctx.on_cleanup(lambda n=name: _delete_job(tx, n))
            names.append(name)

    jobs = _terminal_jobs(ctx, tx, prefix, names, budget_s=_budget_s(ctx, 900.0))

    problems = []
    rows = []
    shares = []
    for i in range(len(SENTENCES)):
        for mode in ("lc", "id"):
            job = jobs[f"{prefix}-{i}-{mode}"]
            state = job["TranscriptionJobStatus"]
            if state != "COMPLETED":
                problems.append(f"{i}-{mode}: {state} {job.get('FailureReason')!r}")
                continue
            if job.get("LanguageCode") != LANGUAGE:
                problems.append(f"{i}-{mode}: LanguageCode {job.get('LanguageCode')!r}")
            if job.get("OutputLocationType") != "CUSTOMER_BUCKET":
                problems.append(f"{i}-{mode}: OutputLocationType {job.get('OutputLocationType')!r}")
            if mode == "id":
                score = job.get("IdentifiedLanguageScore")
                if job.get("IdentifyLanguage") is not True or not (score and 0 < score <= 1):
                    problems.append(
                        f"{i}-id: IdentifyLanguage {job.get('IdentifyLanguage')!r} score {score!r}"
                    )
            body = json.loads(
                s3.get_object(Bucket=bucket, Key=f"out/{i}-{mode}.json")["Body"].read()
            )
            results = body["results"]
            if mode == "id" and results.get("language_code") != LANGUAGE:
                problems.append(
                    f"{i}-id: transcript language_code {results.get('language_code')!r}"
                )
            heard = " ".join(t["transcript"] for t in results["transcripts"])
            share = _recovery(i, heard)
            shares.append(share)
            rows.append(f"{i}-{mode}={share:.2f}")
            if share < FLOOR:
                problems.append(
                    f"{i}-{mode}: recovered {share:.2f} < the per-item floor {FLOOR} from {heard!r}"
                )
            last = 0.0
            for item in results["items"]:
                if item["type"] != "pronunciation":
                    continue
                start, end = float(item["start_time"]), float(item["end_time"])
                if not (last <= start <= end):
                    problems.append(
                        f"{i}-{mode}: item {start}-{end} starts before {last} or ends before it starts"
                    )
                    break
                last = start
    mean = sum(shares) / len(shares) if shares else 0.0
    if mean < THRESHOLD:
        problems.append(f"mean recovery {mean:.2f} over {len(shares)} transcripts < {THRESHOLD}")
    assert not problems, (
        f"{len(problems)} problem(s) over {len(names)} jobs: {problems!r} recovery {rows!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
