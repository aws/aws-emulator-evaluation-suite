"""get-celebrity-recognition-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-celebrity-recognition-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["rekognition"]

# A 3 s, 10 fps H.264 MP4 of a frontal portrait photograph (CC0), 9926 bytes.
_PORTRAIT_MP4 = (
    "AAAAIGZ0eXBpc29tAAACAGlzb21pc28yYXZjMW1wNDEAAAQxbW9vdgAAAGxtdmhkAAAAAAAAAAAAAAAAAAAD6AAA"
    "C7gAAQAAAQAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAgAAA1x0cmFrAAAAXHRraGQAAAADAAAAAAAAAAAAAAABAAAAAAAAC7gAAAAAAAAAAAAA"
    "AAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAAUAp7QGOAAAAAAAkZWR0cwAAABxlbHN0"
    "AAAAAAAAAAEAAAu4AAAIAAABAAAAAALUbWRpYQAAACBtZGhkAAAAAAAAAAAAAAAAAAAoAAAAeABVxAAAAAAALWhk"
    "bHIAAAAAAAAAAHZpZGUAAAAAAAAAAAAAAABWaWRlb0hhbmRsZXIAAAACf21pbmYAAAAUdm1oZAAAAAEAAAAAAAAA"
    "AAAAACRkaW5mAAAAHGRyZWYAAAAAAAAAAQAAAAx1cmwgAAAAAQAAAj9zdGJsAAAAx3N0c2QAAAAAAAAAAQAAALdh"
    "dmMxAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAUABjgBIAAAASAAAAAAAAAABFExhdmM2MS4zLjEwMCBsaWJ4MjY0"
    "AAAAAAAAAAAAAAAAGP//AAAAPWF2Y0MBZAAW/+EAH2dkABascgRBQM/r/wejB6IpQAAAAwBAAAAFA8WLYRgBAAdo"
    "6EOGSyLA/fj4AAAAABBwYXNwAACB0QAAgcAAAAAUYnRydAAAAAAAAFu4AABbuAAAABhzdHRzAAAAAAAAAAEAAAAe"
    "AAAEAAAAABRzdHNzAAAAAAAAAAEAAAABAAAAiGN0dHMAAAAAAAAADwAAAAEAAAgAAAAAAQAAKAAAAAABAAAQAAAA"
    "AAMAAAAAAAAABAAABAAAAAABAAAoAAAAAAEAABAAAAAAAwAAAAAAAAAEAAAEAAAAAAEAACgAAAAAAQAAEAAAAAAD"
    "AAAAAAAAAAQAAAQAAAAAAQAADAAAAAABAAAEAAAAABxzdHNjAAAAAAAAAAEAAAABAAAAHgAAAAEAAACMc3RzegAA"
    "AAAAAAAAAAAAHgAAIKgAAAAUAAAADgAAAA4AAAAOAAAADgAAAA4AAAAOAAAADgAAAA4AAAAWAAAADgAAAA4AAAAO"
    "AAAADgAAAA4AAAAOAAAADgAAAA4AAAAYAAAADwAAAA8AAAAPAAAADwAAAA4AAAAOAAAADgAAAA4AAAAZAAAADgAA"
    "ABRzdGNvAAAAAAAAAAEAAARhAAAAYXVkdGEAAABZbWV0YQAAAAAAAAAhaGRscgAAAAAAAAAAbWRpcmFwcGwAAAAA"
    "AAAAAAAAAAAsaWxzdAAAACSpdG9vAAAAHGRhdGEAAAABAAAAAExhdmY2MS4xLjEwMAAAAAhmcmVlAAAibW1kYXQA"
    "AAKxBgX//63cRem95tlIt5Ys2CDZI+7veDI2NCAtIGNvcmUgMTY0IHIzMTkxIDQ2MTNhYzMgLSBILjI2NC9NUEVH"
    "LTQgQVZDIGNvZGVjIC0gQ29weWxlZnQgMjAwMy0yMDI0IC0gaHR0cDovL3d3dy52aWRlb2xhbi5vcmcveDI2NC5o"
    "dG1sIC0gb3B0aW9uczogY2FiYWM9MSByZWY9MTYgZGVibG9jaz0xOjA6MCBhbmFseXNlPTB4MzoweDEzMyBtZT11"
    "bWggc3VibWU9MTAgcHN5PTEgcHN5X3JkPTEuMDA6MC4wMCBtaXhlZF9yZWY9MSBtZV9yYW5nZT0yNCBjaHJvbWFf"
    "bWU9MSB0cmVsbGlzPTIgOHg4ZGN0PTEgY3FtPTAgZGVhZHpvbmU9MjEsMTEgZmFzdF9wc2tpcD0xIGNocm9tYV9x"
    "cF9vZmZzZXQ9LTIgdGhyZWFkcz0xMiBsb29rYWhlYWRfdGhyZWFkcz0yIHNsaWNlZF90aHJlYWRzPTAgbnI9MCBk"
    "ZWNpbWF0ZT0xIGludGVybGFjZWQ9MCBibHVyYXlfY29tcGF0PTAgY29uc3RyYWluZWRfaW50cmE9MCBiZnJhbWVz"
    "PTggYl9weXJhbWlkPTIgYl9hZGFwdD0yIGJfYmlhcz0wIGRpcmVjdD0zIHdlaWdodGI9MSBvcGVuX2dvcD0wIHdl"
    "aWdodHA9MiBrZXlpbnQ9MjUwIGtleWludF9taW49MTAgc2NlbmVjdXQ9NDAgaW50cmFfcmVmcmVzaD0wIHJjX2xv"
    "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"
    "tEymAAT/AAADAFVBAAAACgGeQ4TyfwAAEfE="
)

# Well-formed for the member (at most 255 characters) but never handed out by the service.
_FORGED_TOKEN = "Zm9yZ2VkLXRva2VuLWZvci1jZWxlYnJpdHktcmVzdWx0cw=="


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _bucket_with_video(ctx, s3, key: str) -> str:
    """Create a tagged bucket holding the portrait video under ``key``; register its removal."""
    bucket = ctx.unique_name("sim2real-rek-celeb-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=key, Body=base64.b64decode(_PORTRAIT_MP4),
                  ContentType="video/mp4")
    ctx.on_cleanup(
        _teardown(lambda b=bucket: s3.delete_object(Bucket=b, Key=key), "NoSuchBucket")
    )
    return bucket


def _finished(ctx, read, ceiling_s: float = 600.0) -> dict:
    """Poll ``read()`` until JobStatus leaves IN_PROGRESS, bounded by the check's time left."""
    left = ctx.time_left()
    budget_s = ceiling_s if left is None else min(ceiling_s, max(0.0, left - 30.0))
    deadline = time.monotonic() + budget_s
    while True:
        resp = read()
        if resp["JobStatus"] != "IN_PROGRESS":
            return resp
        if time.monotonic() > deadline:
            raise AssertionError(f"the video job was still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetCelebrityRecognition on a finished job refuses a NextToken the service never issued
    with InvalidPaginationTokenException, while the identical read with the token the job
    issued returns the next page of the same job.
    """
    rek = ctx.client("rekognition")
    s3 = ctx.client("s3")
    key = "clips/portrait.mp4"
    bucket = _bucket_with_video(ctx, s3, key)

    job_id = rek.start_celebrity_recognition(
        Video={"S3Object": {"Bucket": bucket, "Name": key}}, JobTag="sim2real-celebrity"
    )["JobId"]
    # The clip stays in place until the job stops reading it.
    ctx.on_cleanup(
        lambda j=job_id: _finished(ctx, lambda: rek.get_celebrity_recognition(JobId=j, MaxResults=1))
    )

    done = _finished(ctx, lambda: rek.get_celebrity_recognition(JobId=job_id, MaxResults=1))
    assert done["JobStatus"] == "SUCCEEDED", (
        f"celebrity recognition on the stored portrait clip ended {done['JobStatus']!r}: "
        f"{done.get('StatusMessage')!r}"
    )
    assert done.get("JobTag") == "sim2real-celebrity", (
        f"the finished job echoed JobTag {done.get('JobTag')!r}, expected 'sim2real-celebrity'"
    )
    assert done["Video"]["S3Object"] == {"Bucket": bucket, "Name": key}, (
        f"the finished job names its video as {done['Video']['S3Object'].get('Name')!r}, "
        f"expected {key!r} in the check's bucket"
    )
    issued = done.get("NextToken")
    assert len(done.get("Celebrities") or []) == 1 and issued, (
        f"a MaxResults 1 read of the finished job held {len(done.get('Celebrities') or [])} "
        f"celebrities and {'a' if issued else 'no'} NextToken; expected 1 and a token"
    )

    got = _refusal(
        lambda: rek.get_celebrity_recognition(JobId=job_id, MaxResults=1, NextToken=_FORGED_TOKEN)
    )
    assert got == ("InvalidPaginationTokenException", "Invalid pagination token"), (
        f"GetCelebrityRecognition with a NextToken it never issued answered {got!r}"
    )

    nxt = rek.get_celebrity_recognition(JobId=job_id, MaxResults=1, NextToken=issued)
    assert nxt["JobStatus"] == "SUCCEEDED" and nxt.get("JobTag") == "sim2real-celebrity", (
        f"the read with the issued token answered JobStatus {nxt['JobStatus']!r}, "
        f"JobTag {nxt.get('JobTag')!r}"
    )
    assert nxt["Video"]["S3Object"] == {"Bucket": bucket, "Name": key}, (
        f"the read with the issued token names its video as "
        f"{nxt['Video']['S3Object'].get('Name')!r}, expected {key!r} in the check's bucket"
    )
    page = nxt.get("Celebrities") or []
    assert len(page) <= 1 and page != done["Celebrities"], (
        f"the issued token's page held {len(page)} celebrities, "
        f"{'repeating' if page == done['Celebrities'] else 'unlike'} the first page"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
