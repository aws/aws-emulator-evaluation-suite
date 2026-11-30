"""start-speech-synthesis-task-unlisted-language-code-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-speech-synthesis-task-unlisted-language-code-rejected"
GROUP = "language-validation"
SERVICES = ["polly"]

# the LanguageCode value set the refusal message lists, in the order the service sends it
_OFFERED = (
    "en-IE", "ar-AE", "en-US", "fr-BE", "en-IN", "es-MX", "en-ZA", "tr-TR", "ru-RU", "ro-RO",
    "pt-PT", "pl-PL", "nl-NL", "it-IT", "is-IS", "fr-FR", "fi-FI", "es-ES", "de-DE", "yue-CN",
    "ko-KR", "en-NZ", "en-GB-WLS", "hi-IN", "de-CH", "arb", "nl-BE", "cy-GB", "cs-CZ", "cmn-CN",
    "da-DK", "en-AU", "pt-BR", "nb-NO", "sv-SE", "ja-JP", "es-US", "ca-ES", "fr-CA", "en-GB",
    "de-AT",
)


def _refusal(ctx, polly, call):
    """(code, message) of the ClientError ``call`` raises.

    A task Polly accepts instead is awaited in cleanup, so its bucket outlives it, and then fails.
    """
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    stray = answer.get("SynthesisTask", {}).get("TaskId")
    if stray:
        ctx.on_cleanup(lambda t=stray: _settled(polly, t, 240))
    accepted = answer.get("SynthesisTask")
    raise AssertionError(f"Polly accepted a task it should have refused: {accepted!r}")


def _own_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-polly-lang-").lower().replace("_", "-")
    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    tag_set = [{"Key": "sim2real", "Value": CHECK}]
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag_set})
    return bucket


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object Polly wrote, then the bucket; only NoSuchBucket counts as gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _settled(polly, task_id: str, budget_s: float) -> dict:
    """Read the task until it is completed or failed; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        task = polly.get_speech_synthesis_task(TaskId=task_id)["SynthesisTask"]
        if task["TaskStatus"] in ("completed", "failed"):
            return task
        if time.monotonic() > deadline:
            raise AssertionError(f"task still {task['TaskStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _budget_s(ctx) -> float:
    """Seconds a task wait may take, leaving the runner a minute for cleanup."""
    left = ctx.time_left()
    return 240.0 if left is None else max(30.0, min(240.0, left - 60))


def _bucket_keys(s3, bucket: str) -> list[str]:
    """Every object key in the check's own bucket, sorted."""
    return sorted(
        item["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for item in page.get("Contents", [])
    )


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """StartSpeechSynthesisTask refuses a LanguageCode that names no language with a
    ValidationException, and starts no task; a listed code the voice does not speak, and en-CA,
    which the refusal's value set omits, are kept on tasks that complete into S3.
    """
    polly = ctx.client("polly")
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)
    request = {
        "OutputFormat": "mp3",
        "OutputS3BucketName": bucket,
        "OutputS3KeyPrefix": "lang",
        "Text": "A short sentence read aloud whatever language code the task names.",
        "VoiceId": "Joanna",
    }

    unknown = "xx-XX"
    got = _refusal(
        ctx, polly, lambda: polly.start_speech_synthesis_task(LanguageCode=unknown, **request)
    )
    expected = (
        f"1 validation error detected: Value '{unknown}' at 'languageCode' failed to satisfy "
        f"constraint: Member must satisfy enum value set: [{', '.join(_OFFERED)}]"
    )
    assert got == ("ValidationException", expected), f"refusal was {got!r}"

    # en-CA is absent from that value set, yet a well-formed code the API still accepts
    started = {}
    for language in ("ja-JP", "en-CA"):
        task = polly.start_speech_synthesis_task(LanguageCode=language, **request)
        task_id = task["SynthesisTask"]["TaskId"]
        # the bucket must outlive the task that writes into it
        ctx.on_cleanup(lambda t=task_id: _settled(polly, t, 240))
        started[language] = task_id

    for language, task_id in started.items():
        done = _settled(polly, task_id, _budget_s(ctx))
        assert done["TaskStatus"] == "completed", (
            f"{language} task ended {done['TaskStatus']!r}: {done.get('TaskStatusReason')!r}"
        )
        kept = done.get("LanguageCode")
        assert kept == language, f"{language} task kept LanguageCode {kept!r}"
        assert done["VoiceId"] == "Joanna", f"task kept VoiceId {done.get('VoiceId')!r}"
        head = s3.head_object(Bucket=bucket, Key=f"lang.{task_id}.mp3")
        assert head["ContentLength"] > 0, f"{language} audio is {head['ContentLength']!r} bytes"

    # the refused request wrote nothing into the check's bucket
    keys = _bucket_keys(s3, bucket)
    wanted = sorted(f"lang.{task_id}.mp3" for task_id in started.values())
    assert keys == wanted, f"objects in the check's bucket: {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
