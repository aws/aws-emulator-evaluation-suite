"""start-text-detection-token-reuse-with-other-filters-rejected."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-text-detection-token-reuse-with-other-filters-rejected"
GROUP = "data-plane"
SERVICES = ["rekognition"]

#: A 2 s, 5 fps, 320x240 H.264 MP4 test pattern.
_CLIP_MP4_B64 = (
    "AAAAIGZ0eXBpc29tAAACAGlzb21pc28yYXZjMW1wNDEAAAOsbW9vdgAAAGxtdmhkAAAAAAAAAAAAAAAAAAAD6AAAB9AAAQAA"
    "AQAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAgAAAtd0cmFrAAAAXHRraGQAAAADAAAAAAAAAAAAAAABAAAAAAAAB9AAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAA"
    "AAAAAAABAAAAAAAAAAAAAAAAAABAAAAAAUAAAADwAAAAAAAkZWR0cwAAABxlbHN0AAAAAAAAAAEAAAfQAAAQAAABAAAAAAJP"
    "bWRpYQAAACBtZGhkAAAAAAAAAAAAAAAAAAAoAAAAUABVxAAAAAAALWhkbHIAAAAAAAAAAHZpZGUAAAAAAAAAAAAAAABWaWRl"
    "b0hhbmRsZXIAAAAB+m1pbmYAAAAUdm1oZAAAAAEAAAAAAAAAAAAAACRkaW5mAAAAHGRyZWYAAAAAAAAAAQAAAAx1cmwgAAAA"
    "AQAAAbpzdGJsAAAAwnN0c2QAAAAAAAAAAQAAALJhdmMxAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAUAA8ABIAAAASAAAAAAA"
    "AAABFExhdmM2MS4zLjEwMCBsaWJ4MjY0AAAAAAAAAAAAAAAAGP//AAAAOGF2Y0MBZAAW/+EAGmdkABascgRBQfsBEAAAAwAQ"
    "AAADAKDxYthGAQAHaOhDg5LIsP34+AAAAAAQcGFzcAAAAAEAAAABAAAAFGJ0cnQAAAAAAAA+/AAAPvwAAAAYc3R0cwAAAAAA"
    "AAABAAAACgAACAAAAAAUc3RzcwAAAAAAAAABAAAAAQAAAFhjdHRzAAAAAAAAAAkAAAABAAAQAAAAAAEAACgAAAAAAQAAEAAA"
    "AAABAAAAAAAAAAEAAAgAAAAAAQAAMAAAAAABAAAQAAAAAAEAAAAAAAAAAgAACAAAAAAcc3RzYwAAAAAAAAABAAAAAQAAAAoA"
    "AAABAAAAPHN0c3oAAAAAAAAAAAAAAAoAAAknAAACBQAAAHwAAABJAAAAQQAAAZIAAADoAAAAUgAAAFgAAABpAAAAFHN0Y28A"
    "AAAAAAAAAQAAA9wAAABhdWR0YQAAAFltZXRhAAAAAAAAACFoZGxyAAAAAAAAAABtZGlyYXBwbAAAAAAAAAAAAAAAACxpbHN0"
    "AAAAJKl0b28AAAAcZGF0YQAAAAEAAAAATGF2ZjYxLjEuMTAwAAAACGZyZWUAAA/HbWRhdAAAAq8GBf//q9xF6b3m2Ui3lizY"
    "INkj7u94MjY0IC0gY29yZSAxNjQgcjMxOTEgNDYxM2FjMyAtIEguMjY0L01QRUctNCBBVkMgY29kZWMgLSBDb3B5bGVmdCAy"
    "MDAzLTIwMjQgLSBodHRwOi8vd3d3LnZpZGVvbGFuLm9yZy94MjY0Lmh0bWwgLSBvcHRpb25zOiBjYWJhYz0xIHJlZj0xNiBk"
    "ZWJsb2NrPTE6MDowIGFuYWx5c2U9MHgzOjB4MTMzIG1lPXVtaCBzdWJtZT0xMCBwc3k9MSBwc3lfcmQ9MS4wMDowLjAwIG1p"
    "eGVkX3JlZj0xIG1lX3JhbmdlPTI0IGNocm9tYV9tZT0xIHRyZWxsaXM9MiA4eDhkY3Q9MSBjcW09MCBkZWFkem9uZT0yMSwx"
    "MSBmYXN0X3Bza2lwPTEgY2hyb21hX3FwX29mZnNldD0tMiB0aHJlYWRzPTcgbG9va2FoZWFkX3RocmVhZHM9MSBzbGljZWRf"
    "dGhyZWFkcz0wIG5yPTAgZGVjaW1hdGU9MSBpbnRlcmxhY2VkPTAgYmx1cmF5X2NvbXBhdD0wIGNvbnN0cmFpbmVkX2ludHJh"
    "PTAgYmZyYW1lcz04IGJfcHlyYW1pZD0yIGJfYWRhcHQ9MiBiX2JpYXM9MCBkaXJlY3Q9MyB3ZWlnaHRiPTEgb3Blbl9nb3A9"
    "MCB3ZWlnaHRwPTIga2V5aW50PTI1MCBrZXlpbnRfbWluPTUgc2NlbmVjdXQ9NDAgaW50cmFfcmVmcmVzaD0wIHJjX2xvb2th"
    "aGVhZD02MCByYz1jcmYgbWJ0cmVlPTEgY3JmPTQwLjAgcWNvbXA9MC42MCBxcG1pbj0wIHFwbWF4PTY5IHFwc3RlcD00IGlw"
    "X3JhdGlvPTEuNDAgYXE9MToxLjAwAIAAAAZwZYiBAAJ//uVF5lkdZ8Hy4ACEWphJOgUVnXKsPFGM+QR+cbLG72A4lHICdPuO"
    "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"
)


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _settled(rek, job_id, budget_s, cap_s):
    """GetTextDetection once the job is SUCCEEDED; FAILED or the budget running out raises."""
    deadline = time.monotonic() + budget_s
    while True:
        resp = rek.get_text_detection(JobId=job_id, MaxResults=5)
        if resp["JobStatus"] == "FAILED":
            raise AssertionError(f"text detection job failed: {resp.get('StatusMessage')!r}")
        if resp["JobStatus"] == "SUCCEEDED":
            return resp
        if time.monotonic() > deadline:
            if budget_s < cap_s:
                raise TimeoutError(
                    f"text detection job still {resp['JobStatus']!r}: the run budget ended first; "
                    "not graded"
                )
            raise AssertionError(f"text detection job still {resp['JobStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_clip(s3, rek, bucket, jobs):
    """Delete the clip and its bucket once no text-detection job is still reading it."""
    deadline = time.monotonic() + 50
    for job_id in jobs:
        while True:
            if rek.get_text_detection(JobId=job_id, MaxResults=1)["JobStatus"] != "IN_PROGRESS":
                break
            if time.monotonic() > deadline:
                raise AssertionError("text detection job never finished; bucket left in place")
            time.sleep(2)
    for undo in (lambda: s3.delete_object(Bucket=bucket, Key="clip.mp4"),
                 lambda: s3.delete_bucket(Bucket=bucket)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartTextDetection with a reused ClientRequestToken returns the first JobId for identical
    parameters and refuses changed filters with IdempotentParameterMismatchException naming the token.
    """
    s3 = ctx.client("s3")
    rek = ctx.client("rekognition")
    bucket = ctx.unique_name("sim2real-behav-rekidem-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    jobs = []
    ctx.on_cleanup(lambda: _remove_clip(s3, rek, bucket, jobs))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_object(Bucket=bucket, Key="clip.mp4", Body=base64.b64decode("".join(_CLIP_MP4_B64)),
                  ContentType="video/mp4")

    token = ctx.unique_name("txt-").replace(".", "-")
    video = {"S3Object": {"Bucket": bucket, "Name": "clip.mp4"}}
    first = rek.start_text_detection(
        Video=video, ClientRequestToken=token, Filters={"WordFilter": {"MinConfidence": 80}}
    )["JobId"]
    jobs.append(first)
    assert isinstance(first, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", first), (
        f"StartTextDetection JobId is not 1-64 of [a-zA-Z0-9_-]: {type(first).__name__} "
        f"of length {len(first) if isinstance(first, str) else 0}"
    )

    repeat = rek.start_text_detection(
        Video=video, ClientRequestToken=token, Filters={"WordFilter": {"MinConfidence": 80}}
    )["JobId"]
    if repeat != first:
        jobs.append(repeat)
    assert repeat == first, "an identical start with the same token minted a second JobId"

    code, message = _refusal(lambda: rek.start_text_detection(
        Video=video, ClientRequestToken=token, Filters={"WordFilter": {"MinConfidence": 40}}
    ))
    assert code == "IdempotentParameterMismatchException", (
        f"the same token with another MinConfidence answered code {code!r}"
    )
    head, tail = "The ClientRequestToken: '", "' you have supplied is already in use."
    assert message.startswith(head) and message.endswith(tail), (
        f"the mismatch refusal message reads {message!r}"
    )
    assert message[len(head):-len(tail)] == token, (
        "the mismatch refusal message does not name the reused token"
    )

    done = _settled(rek, first, _budget_s(ctx, 600.0, 120), 600.0)
    assert done["VideoMetadata"]["FrameHeight"] == 240, (
        f"VideoMetadata of the finished job: {done['VideoMetadata']!r}"
    )
    assert done["JobId"] == first, "GetTextDetection answered for a different job"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
