"""start-label-detection-reused-token-changed-confidence-rejected."""
from __future__ import annotations

import base64
import re
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-label-detection-reused-token-changed-confidence-rejected"
GROUP = "idempotency"
SERVICES = ["rekognition"]

# IdempotentParameterMismatchException's fixed sentence, which quotes the reused token in between.
_IN_USE_HEAD = "The ClientRequestToken: '"
_IN_USE_TAIL = "' you have supplied is already in use."

# A 2 s, 5 fps, 320x240 H.264 MP4 of one flat colour, so the job has a real stored video to read.
_CLIP_B64 = (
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
_CLIP_WIDTH = 320
_CLIP_HEIGHT = 240
# The clip's movie header: ten samples at 5 fps.
_CLIP_FPS = 5.0
# The JobId shape: 1 to 64 letters, digits, hyphens or underscores.
_JOB_ID = re.compile(r"[a-zA-Z0-9_-]{1,64}")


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _drop_bucket(ctx, s3, rek, bucket: str, jobs: list) -> None:
    """Delete the bucket only after every job reading it has finished."""
    for job_id in jobs:
        _finished_job(rek, job_id, _wait_budget(ctx, 50.0))
    listing = s3.list_objects_v2(Bucket=bucket)
    for obj in listing.get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _finished_job(rek, job_id: str, budget_s: float) -> dict:
    """GetLabelDetection for ``job_id`` once it leaves IN_PROGRESS; raises when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        answer = rek.get_label_detection(JobId=job_id, MaxResults=1)
        if answer["JobStatus"] != "IN_PROGRESS":
            return answer
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"label job still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _wait_budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 20.0))


def _clip_millis(clip: bytes) -> int:
    """The clip's length in ms, from the duration and timescale of its mdhd box."""
    box = clip.find(b"mdhd")
    timescale, duration = struct.unpack(">II", clip[box + 16:box + 24])
    return round(duration * 1000 / timescale)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A label job's ClientRequestToken reused with a changed MinConfidence is refused, while the
    identical request keeps answering the first JobId and that one job analyses the stored video.

    Reference: https://docs.aws.amazon.com/rekognition/latest/dg/api-video.html
    """
    s3 = ctx.client("s3")
    rek = ctx.client("rekognition")
    bucket = ctx.unique_name("sim2real-rek-lbltok-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    jobs: list[str] = []
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(ctx, s3, rek, bucket, jobs), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="clip.mp4", Body=base64.b64decode(_CLIP_B64),
                  ContentType="video/mp4")

    video = {"S3Object": {"Bucket": bucket, "Name": "clip.mp4"}}
    token = ctx.unique_name("lbl-")
    job_id = rek.start_label_detection(Video=video, ClientRequestToken=token,
                                       MinConfidence=70.0)["JobId"]
    jobs.append(job_id)
    assert isinstance(job_id, str) and _JOB_ID.fullmatch(job_id), (
        f"the first start answered a JobId of {len(str(job_id))} characters outside the JobId shape"
    )

    again = rek.start_label_detection(Video=video, ClientRequestToken=token,
                                      MinConfidence=70.0)["JobId"]
    assert again == job_id, "the identical request with the same token answered a different JobId"

    code, message = _refusal(lambda: rek.start_label_detection(
        Video=video, ClientRequestToken=token, MinConfidence=71.0))
    assert code == "IdempotentParameterMismatchException", (
        f"reusing the token with MinConfidence 71 instead of 70 answered code {code!r}: {message!r}"
    )
    assert message.startswith(_IN_USE_HEAD) and message.endswith(_IN_USE_TAIL), (
        f"the mismatch message {message!r} is not the token-in-use sentence"
    )
    quoted = message[len(_IN_USE_HEAD):-len(_IN_USE_TAIL)]
    assert quoted == token, "the mismatch message quoted a token other than the one sent"

    after = rek.start_label_detection(Video=video, ClientRequestToken=token,
                                      MinConfidence=70.0)["JobId"]
    assert after == job_id, (
        "after the refused request the original request no longer answered the first JobId"
    )

    done = _finished_job(rek, job_id, _wait_budget(ctx, 420.0))
    assert done["JobStatus"] == "SUCCEEDED", (
        f"the label job ended {done['JobStatus']!r} ({done.get('StatusMessage')!r}), not SUCCEEDED"
    )
    meta = done["VideoMetadata"]
    shape = (meta["FrameWidth"], meta["FrameHeight"])
    assert shape == (_CLIP_WIDTH, _CLIP_HEIGHT), (
        f"the job read a {shape[0]}x{shape[1]} video, expected {_CLIP_WIDTH}x{_CLIP_HEIGHT}"
    )
    clip_ms = _clip_millis(base64.b64decode(_CLIP_B64))
    assert meta["DurationMillis"] == clip_ms, (
        f"the job read a video of {meta['DurationMillis']} ms, the clip's header says {clip_ms} ms"
    )
    assert abs(meta["FrameRate"] - _CLIP_FPS) < 0.01, (
        f"the job read a video at {meta['FrameRate']} fps, expected {_CLIP_FPS}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
