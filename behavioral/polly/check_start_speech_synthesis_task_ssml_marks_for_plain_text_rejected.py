"""start-speech-synthesis-task-ssml-marks-for-plain-text-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-speech-synthesis-task-ssml-marks-for-plain-text-rejected"
GROUP = "validation"
SERVICES = ["polly", "s3"]

MARK_NAME = "turnpoint"
MARK_TAG = f'<mark name="{MARK_NAME}"/>'
SSML_TEXT = f"<speak>The bell rang twice before {MARK_TAG}the doors opened.</speak>"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        accepted = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but was accepted: {accepted!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _keys(s3, bucket: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


def _empty_and_delete(s3, bucket: str) -> None:
    for key in _keys(s3, bucket):
        s3.delete_object(Bucket=bucket, Key=key)
    s3.delete_bucket(Bucket=bucket)


def _settle(polly, task_id: str, budget_s: float = 240.0) -> dict:
    """Poll the task until it reaches completed or failed; raise if it does not in time."""
    deadline = time.monotonic() + budget_s
    while True:
        task = polly.get_speech_synthesis_task(TaskId=task_id)["SynthesisTask"]
        if task["TaskStatus"] in ("completed", "failed"):
            return task
        if time.monotonic() > deadline:
            raise AssertionError(f"task still {task['TaskStatus']!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Requesting ssml speech marks for plain-text input is refused and writes nothing; the same
    request as SSML completes and its ssml mark names the <mark> tag at its byte offsets.

    Reference: https://docs.aws.amazon.com/polly/latest/APIReference/API_StartSpeechSynthesisTask.html
    Reference: https://docs.aws.amazon.com/polly/latest/dg/sp-mks-example2.html
    """
    polly = ctx.client("polly")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-pollymk-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    request = {
        "Engine": "standard",
        "OutputFormat": "json",
        "OutputS3BucketName": bucket,
        "SpeechMarkTypes": ["ssml"],
        "Text": SSML_TEXT,
        "VoiceId": "Joanna",
    }

    got = _refusal(lambda: polly.start_speech_synthesis_task(TextType="text", **request))
    assert got == (
        "SsmlMarksNotSupportedForTextTypeException",
        "SSML Speech marks are not supported for this text type",
    ), f"ssml marks with TextType=text answered {got!r}"

    leaked = _keys(s3, bucket)
    assert leaked == [], f"the refused task still wrote objects to the bucket: {leaked!r}"

    task = polly.start_speech_synthesis_task(TextType="ssml", **request)["SynthesisTask"]
    task_id = task["TaskId"]
    # The bucket is deleted only once the task has stopped writing to it.
    ctx.on_cleanup(lambda: _settle(polly, task_id))
    assert task["TextType"] == "ssml", f"the accepted task reports TextType {task['TextType']!r}"
    assert task["SpeechMarkTypes"] == ["ssml"], (
        f"the accepted task reports SpeechMarkTypes {task['SpeechMarkTypes']!r}"
    )

    final = _settle(polly, task_id)
    assert final["TaskStatus"] == "completed", (
        f"the SSML task ended {final['TaskStatus']!r}: {final.get('TaskStatusReason')!r}"
    )

    written = _keys(s3, bucket)
    assert written == [f"{task_id}.marks"], (
        f"the completed task wrote {written!r}, expected one object named for its task id"
    )
    body = s3.get_object(Bucket=bucket, Key=written[0])["Body"].read().decode("utf-8")
    marks = [json.loads(line) for line in body.splitlines() if line.strip()]
    assert {m["type"] for m in marks} == {"ssml"}, f"speech mark types were {marks!r}"

    start = SSML_TEXT.encode("utf-8").index(MARK_TAG.encode("utf-8"))
    expected = (MARK_NAME, start, start + len(MARK_TAG.encode("utf-8")))
    seen = [(m["value"], m["start"], m["end"]) for m in marks]
    assert seen == [expected], f"ssml speech marks were {seen!r}, expected [{expected!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
