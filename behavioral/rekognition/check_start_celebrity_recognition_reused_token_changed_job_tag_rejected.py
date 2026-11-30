"""start-celebrity-recognition-reused-token-changed-job-tag-rejected."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-celebrity-recognition-reused-token-changed-job-tag-rejected"
GROUP = "idempotency"
SERVICES = ["rekognition"]

# IdempotentParameterMismatchException's fixed sentence, which quotes the reused token in between.
_IN_USE_HEAD = "The ClientRequestToken: '"
_IN_USE_TAIL = "' you have supplied is already in use."

# What the model allows a JobId to be: letters, digits, '-' and '_', 1 to 64 of them.
_JOB_ID_SHAPE = re.compile(r"[a-zA-Z0-9_-]{1,64}")

# Two seconds of a flat-colour 320x240 H.264 MP4 at 5 fps: a stored video holding no one.
_VIDEO_B64 = (
    "AAAAIGZ0eXBpc29tAAACAGlzb21pc28yYXZjMW1wNDEAAANobW9vdgAAAGxtdmhkAAAAAAAAAAAAAAAAAAAD6AAAB9AAAQAA"
    "AQAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAgAAArd0cmFrAAAAXHRraGQAAAADAAAAAAAAAAAAAAABAAAAAAAAB9AAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAA"
    "AAAAAAABAAAAAAAAAAAAAAAAAABAAAAAAUAAAADwAAAAAAAkZWR0cwAAABxlbHN0AAAAAAAAAAEAAAfQAAAQAAABAAAAAAIv"
    "bWRpYQAAACBtZGhkAAAAAAAAAAAAAAAAAAAoAAAAUABVxAAAAAAALWhkbHIAAAAAAAAAAHZpZGUAAAAAAAAAAAAAAABWaWRl"
    "b0hhbmRsZXIAAAAB2m1pbmYAAAAUdm1oZAAAAAEAAAAAAAAAAAAAACRkaW5mAAAAHGRyZWYAAAAAAAAAAQAAAAx1cmwgAAAA"
    "AQAAAZpzdGJsAAAAwnN0c2QAAAAAAAAAAQAAALJhdmMxAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAUAA8ABIAAAASAAAAAAA"
    "AAABDExhdmMgbGlieDI2NAAAAAAAAAAAAAAAAAAAAAAAAAAAGP//AAAAOGF2Y0MBZAAW/+EAGmdkABascgRBQfsBEAAAAwAQ"
    "AAADAKDxYthGAQAHaOhDg5LIsP34+AAAAAAQcGFzcAAAAAEAAAABAAAAFGJ0cnQAAAAAAAANuAAADbgAAAAYc3R0cwAAAAAA"
    "AAABAAAACgAACAAAAAAUc3RzcwAAAAAAAAABAAAAAQAAADhjdHRzAAAAAAAAAAUAAAABAAAQAAAAAAEAAFAAAAAAAQAAIAAA"
    "AAADAAAAAAAAAAQAAAgAAAAAHHN0c2MAAAAAAAAAAQAAAAEAAAAKAAAAAQAAADxzdHN6AAAAAAAAAAAAAAAKAAAC7wAAAA8A"
    "AAAOAAAADgAAAA4AAAAOAAAADgAAAA4AAAAOAAAADgAAABRzdGNvAAAAAAAAAAEAAAOYAAAAPXVkdGEAAAA1bWV0YQAAAAAA"
    "AAAhaGRscgAAAAAAAAAAbWRpcmFwcGwAAAAAAAAAAAAAAAAIaWxzdAAAAAhmcmVlAAADdm1kYXQAAAKvBgX//6vcRem95tlI"
    "t5Ys2CDZI+7veDI2NCAtIGNvcmUgMTY0IHIzMTkxIDQ2MTNhYzMgLSBILjI2NC9NUEVHLTQgQVZDIGNvZGVjIC0gQ29weWxl"
    "ZnQgMjAwMy0yMDI0IC0gaHR0cDovL3d3dy52aWRlb2xhbi5vcmcveDI2NC5odG1sIC0gb3B0aW9uczogY2FiYWM9MSByZWY9"
    "MTYgZGVibG9jaz0xOjA6MCBhbmFseXNlPTB4MzoweDEzMyBtZT11bWggc3VibWU9MTAgcHN5PTEgcHN5X3JkPTEuMDA6MC4w"
    "MCBtaXhlZF9yZWY9MSBtZV9yYW5nZT0yNCBjaHJvbWFfbWU9MSB0cmVsbGlzPTIgOHg4ZGN0PTEgY3FtPTAgZGVhZHpvbmU9"
    "MjEsMTEgZmFzdF9wc2tpcD0xIGNocm9tYV9xcF9vZmZzZXQ9LTIgdGhyZWFkcz03IGxvb2thaGVhZF90aHJlYWRzPTEgc2xp"
    "Y2VkX3RocmVhZHM9MCBucj0wIGRlY2ltYXRlPTEgaW50ZXJsYWNlZD0wIGJsdXJheV9jb21wYXQ9MCBjb25zdHJhaW5lZF9p"
    "bnRyYT0wIGJmcmFtZXM9OCBiX3B5cmFtaWQ9MiBiX2FkYXB0PTIgYl9iaWFzPTAgZGlyZWN0PTMgd2VpZ2h0Yj0xIG9wZW5f"
    "Z29wPTAgd2VpZ2h0cD0yIGtleWludD0yNTAga2V5aW50X21pbj01IHNjZW5lY3V0PTQwIGludHJhX3JlZnJlc2g9MCByY19s"
    "b29rYWhlYWQ9NjAgcmM9Y3JmIG1idHJlZT0xIGNyZj00MC4wIHFjb21wPTAuNjAgcXBtaW49MCBxcG1heD02OSBxcHN0ZXA9"
    "NCBpcF9yYXRpbz0xLjQwIGFxPTE6MS4wMACAAAAAOGWIgQACf/5vgVi8ChF+KI15/frTCtspiF1FYvoAAAMCbpAACSgZ5Muy"
    "AAADAAADAAADAAADABwxAAAAC0GaCS2If/8AAATMAAAACkGeEIcQS/8ABSUAAAAKAZ4YJoh//wAH3AAAAAoBnhhGiH//AAfd"
    "AAAACgGeGGaIf/8AB90AAAAKAZ4YrUh//wAH3QAAAAoBnhjNSH//AAfdAAAACgGeGO1If/8AB9wAAAAKAZ4ZDUh//wAH3A=="
)


def _teardown(undo, *not_found: str):
    """Wrap ``undo`` so a failed delete raises unless the code says the resource is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused_with(fn) -> tuple[str, str]:
    """Return the error code and message of ``fn``'s refusal; raise if it is accepted."""
    try:
        accepted = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the request was accepted, expected a refusal: {accepted!r}")


def _bound(ctx, ceiling_s: float) -> float:
    left = ctx.time_left()
    return ceiling_s if left is None else max(1.0, min(ceiling_s, left - 20.0))


def _celebrity_result(rek, job_id: str, budget_s: float) -> dict:
    """Poll GetCelebrityRecognition until the job is no longer IN_PROGRESS, within ``budget_s``."""
    stop_at = time.monotonic() + budget_s
    nap = 2.0
    while True:
        reply = rek.get_celebrity_recognition(JobId=job_id, MaxResults=1)
        if reply["JobStatus"] != "IN_PROGRESS":
            return reply
        if time.monotonic() + nap > stop_at:
            raise AssertionError(f"celebrity job did not finish within {budget_s:.0f}s")
        time.sleep(nap)
        nap = min(nap * 1.5, 10.0)


def _remove_bucket(ctx, s3, rek, bucket: str, started: list) -> None:
    """Remove the video bucket once each job started on it is finished."""
    for job_id in started:
        _celebrity_result(rek, job_id, _bound(ctx, 50.0))
    for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Reusing a celebrity job's ClientRequestToken with a different JobTag is refused; the identical
    request still answers the first JobId, and that job succeeds finding no celebrity in the video.

    Reference: https://docs.aws.amazon.com/rekognition/latest/dg/api-video.html
    """
    s3 = ctx.client("s3")
    rek = ctx.client("rekognition")
    bucket = ctx.unique_name("sim2real-rek-celebtok-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    started: list[str] = []
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(ctx, s3, rek, bucket, started),
                             "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="empty-room.mp4", Body=base64.b64decode(_VIDEO_B64),
                  ContentType="video/mp4")

    source = {"S3Object": {"Bucket": bucket, "Name": "empty-room.mp4"}}
    token = ctx.unique_name("celeb-")
    first = rek.start_celebrity_recognition(Video=source, ClientRequestToken=token,
                                            JobTag="first-pass")["JobId"]
    started.append(first)
    assert isinstance(first, str) and _JOB_ID_SHAPE.fullmatch(first), (
        f"the first start returned a {len(str(first))}-character JobId that breaks the JobId pattern"
    )

    repeat = rek.start_celebrity_recognition(Video=source, ClientRequestToken=token,
                                             JobTag="first-pass")["JobId"]
    assert repeat == first, "repeating the identical request with its token minted a second JobId"

    code, message = _refused_with(lambda: rek.start_celebrity_recognition(
        Video=source, ClientRequestToken=token, JobTag="second-pass"))
    assert code == "IdempotentParameterMismatchException", (
        f"the token reused with JobTag second-pass instead of first-pass answered code {code!r}: {message!r}"
    )
    assert message.startswith(_IN_USE_HEAD) and message.endswith(_IN_USE_TAIL), (
        f"the mismatch message {message!r} is not the token-in-use sentence"
    )
    quoted = message[len(_IN_USE_HEAD):-len(_IN_USE_TAIL)]
    assert quoted == token, "the mismatch message quoted a token other than the one sent"

    still = rek.start_celebrity_recognition(Video=source, ClientRequestToken=token,
                                            JobTag="first-pass")["JobId"]
    assert still == first, "the refused request rebound the token away from the first JobId"

    result = _celebrity_result(rek, first, _bound(ctx, 420.0))
    assert result["JobStatus"] == "SUCCEEDED", (
        f"celebrity job ended {result['JobStatus']!r}: {result.get('StatusMessage')!r}"
    )
    celebrities = result["Celebrities"]
    assert celebrities == [], f"a video of one flat colour yielded celebrities {celebrities!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
