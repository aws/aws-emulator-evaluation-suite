"""get-celebrity-recognition-of-a-face-detection-job-rejected-not-found."""
from __future__ import annotations

import base64
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-celebrity-recognition-of-a-face-detection-job-rejected-not-found"
GROUP = "rejected"
SERVICES = ["rekognition"]

# MP4 clip, H.264 320x240, 10 frame/s for 2000 ms, every frame the same colour (nobody in it).
_VIDEO_B64 = (
    "AAAAIGZ0eXBpc29tAAACAGlzb21pc28yYXZjMW1wNDEAAAO4bW9vdgAAAGxtdmhkAAAAAAAAAAAAAAAAAAAD6AAA"
    "B9AAAQAAAQAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAgAAAwd0cmFrAAAAXHRraGQAAAADAAAAAAAAAAAAAAABAAAAAAAAB9AAAAAAAAAAAAAA"
    "AAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAAUAAAADwAAAAAAAkZWR0cwAAABxlbHN0"
    "AAAAAAAAAAEAAAfQAAAIAAABAAAAAAJ/bWRpYQAAACBtZGhkAAAAAAAAAAAAAAAAAAAoAAAAUABVxAAAAAAALWhk"
    "bHIAAAAAAAAAAHZpZGUAAAAAAAAAAAAAAABWaWRlb0hhbmRsZXIAAAACKm1pbmYAAAAUdm1oZAAAAAEAAAAAAAAA"
    "AAAAACRkaW5mAAAAHGRyZWYAAAAAAAAAAQAAAAx1cmwgAAAAAQAAAepzdGJsAAAAwnN0c2QAAAAAAAAAAQAAALJh"
    "dmMxAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAUAA8ABIAAAASAAAAAAAAAABDExhdmMgbGlieDI2NAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAGP//AAAAOGF2Y0MBZAAW/+EAGmdkABascgRBQfsBEAAAAwAQAAADAUDxYthGAQAHaOhDgTSy"
    "LP34+AAAAAAQcGFzcAAAAAEAAAABAAAAFGJ0cnQAAAAAAAAQIAAAECAAAAAYc3R0cwAAAAAAAAABAAAAFAAABAAA"
    "AAAUc3RzcwAAAAAAAAABAAAAAQAAAGBjdHRzAAAAAAAAAAoAAAABAAAIAAAAAAEAACgAAAAAAQAAEAAAAAADAAAA"
    "AAAAAAQAAAQAAAAAAQAAKAAAAAABAAAQAAAAAAMAAAAAAAAABAAABAAAAAABAAAIAAAAABxzdHNjAAAAAAAAAAEA"
    "AAABAAAAFAAAAAEAAABkc3RzegAAAAAAAAAAAAAAFAAAAu8AAAAPAAAADgAAAA4AAAAOAAAADgAAAA4AAAAOAAAA"
    "DgAAAA4AAAAUAAAADgAAAA4AAAAOAAAADgAAAA4AAAAOAAAADgAAAA4AAAAWAAAAFHN0Y28AAAAAAAAAAQAAA+gA"
    "AAA9dWR0YQAAADVtZXRhAAAAAAAAACFoZGxyAAAAAAAAAABtZGlyYXBwbAAAAAAAAAAAAAAAAAhpbHN0AAAACGZy"
    "ZWUAAAQQbWRhdAAAArAGBf//rNxF6b3m2Ui3lizYINkj7u94MjY0IC0gY29yZSAxNjQgcjMxOTEgNDYxM2FjMyAt"
    "IEguMjY0L01QRUctNCBBVkMgY29kZWMgLSBDb3B5bGVmdCAyMDAzLTIwMjQgLSBodHRwOi8vd3d3LnZpZGVvbGFu"
    "Lm9yZy94MjY0Lmh0bWwgLSBvcHRpb25zOiBjYWJhYz0xIHJlZj0xNiBkZWJsb2NrPTE6MDowIGFuYWx5c2U9MHgz"
    "OjB4MTMzIG1lPXVtaCBzdWJtZT0xMCBwc3k9MSBwc3lfcmQ9MS4wMDowLjAwIG1peGVkX3JlZj0xIG1lX3Jhbmdl"
    "PTI0IGNocm9tYV9tZT0xIHRyZWxsaXM9MiA4eDhkY3Q9MSBjcW09MCBkZWFkem9uZT0yMSwxMSBmYXN0X3Bza2lw"
    "PTEgY2hyb21hX3FwX29mZnNldD0tMiB0aHJlYWRzPTcgbG9va2FoZWFkX3RocmVhZHM9MSBzbGljZWRfdGhyZWFk"
    "cz0wIG5yPTAgZGVjaW1hdGU9MSBpbnRlcmxhY2VkPTAgYmx1cmF5X2NvbXBhdD0wIGNvbnN0cmFpbmVkX2ludHJh"
    "PTAgYmZyYW1lcz04IGJfcHlyYW1pZD0yIGJfYWRhcHQ9MiBiX2JpYXM9MCBkaXJlY3Q9MyB3ZWlnaHRiPTEgb3Bl"
    "bl9nb3A9MCB3ZWlnaHRwPTIga2V5aW50PTI1MCBrZXlpbnRfbWluPTEwIHNjZW5lY3V0PTQwIGludHJhX3JlZnJl"
    "c2g9MCByY19sb29rYWhlYWQ9NjAgcmM9Y3JmIG1idHJlZT0xIGNyZj00NS4wIHFjb21wPTAuNjAgcXBtaW49MCBx"
    "cG1heD02OSBxcHN0ZXA9NCBpcF9yYXRpbz0xLjQwIGFxPTE6MS4wMACAAAAAN2WIgQACX/1CZ4E6/jk5z8mnXoZR"
    "/2wzTIDtBql8AASdtP+KyVgbXgBGwAArw99dIaU4jI82sg8AAAALQZoJLYgj/wAAKCAAAAAKQZ4QhxBD/wAMCQAA"
    "AAoBnhgmiG//AA+YAAAACgGeGEaIb/8AD5kAAAAKAZ4YZohv/wAPmQAAAAoBnhitSG//AA+ZAAAACgGeGM1Ib/8A"
    "D5kAAAAKAZ4Y7Uhv/wAPmAAAAAoBnhkNSG//AA+YAAAAEEGaGkk1AgLRMpgQ7wAAg4EAAAAKQZ4hpcQQ/wAMCAAA"
    "AAoBnilFohv/AA+YAAAACgGeKWWiG/8AD5kAAAAKAZ4phaIb/wAPmQAAAAoBninMkhv/AA+ZAAAACgGeKeySG/8A"
    "D5gAAAAKAZ4qDJIb/wAPmAAAAAoBnioskhv/AA+ZAAAAEkGaKmm1AgLa0TKYAQ3/AADpgA=="
)
_NAME = "nobody.mp4"


def _denied(op):
    """``(code, message)`` from the ClientError ``op`` raises; a reply instead is a failure."""
    try:
        reply = op()
    except ClientError as e:
        return e.response["Error"]["Code"], e.response["Error"].get("Message")
    raise AssertionError(f"the call returned {reply!r} instead of being refused")


def _ignore_gone(remove, *gone):
    def act():
        try:
            remove()
        except ClientError as e:
            if e.response["Error"]["Code"] not in gone:
                raise

    return act


def _limit_s(ctx, most_s, keep_s):
    """Up to ``most_s`` seconds, leaving ``keep_s`` of the runner's time unspent."""
    have = ctx.time_left()
    return most_s if have is None else max(10.0, min(most_s, have - keep_s))


def _done(read, job_id, limit_s):
    """The first ``read(JobId=job_id)`` whose JobStatus is no longer IN_PROGRESS."""
    give_up = time.monotonic() + limit_s
    while True:
        reply = read(JobId=job_id)
        if reply["JobStatus"] != "IN_PROGRESS":
            return reply
        if time.monotonic() > give_up:
            raise AssertionError(f"job still IN_PROGRESS after {limit_s:.0f}s")
        time.sleep(2)


def _clip_millis(clip: bytes) -> int:
    """The clip's length in ms, from the duration and timescale of its mdhd box."""
    box = clip.find(b"mdhd")
    timescale, duration = struct.unpack(">II", clip[box + 16:box + 24])
    return round(duration * 1000 / timescale)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetCelebrityRecognition reads only celebrity jobs: its own job succeeds with the clip's
    metadata and no celebrities, while a face detection JobId from the same account is refused
    ResourceNotFoundException and a made-up NextToken InvalidPaginationTokenException.
    """
    s3 = ctx.client("s3")
    rek = ctx.client("rekognition")
    bucket = ctx.unique_name("sim2real-rek-celebvid-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_ignore_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_NAME, Body=base64.b64decode("".join(_VIDEO_B64)))
    ctx.on_cleanup(_ignore_gone(lambda: s3.delete_object(Bucket=bucket, Key=_NAME), "NoSuchBucket"))
    clip = {"S3Object": {"Bucket": bucket, "Name": _NAME}}

    celeb_job = rek.start_celebrity_recognition(Video=clip)["JobId"]
    ctx.on_cleanup(lambda: _done(rek.get_celebrity_recognition, celeb_job, _limit_s(ctx, 300.0, 20.0)))
    face_job = rek.start_face_detection(Video=clip)["JobId"]
    ctx.on_cleanup(lambda: _done(rek.get_face_detection, face_job, _limit_s(ctx, 300.0, 20.0)))
    assert face_job != celeb_job, "two different start operations returned the same JobId"

    celeb = _done(rek.get_celebrity_recognition, celeb_job, _limit_s(ctx, 600.0, 120.0))
    assert celeb["JobStatus"] == "SUCCEEDED", (
        f"celebrity job ended {celeb['JobStatus']!r}: {celeb.get('StatusMessage')!r}"
    )
    meta = celeb["VideoMetadata"]
    observed = (meta["Codec"], meta["FrameWidth"], meta["FrameHeight"], meta["FrameRate"])
    assert observed == ("h264", 320, 240, 10.0), f"VideoMetadata gave {observed!r} for the clip"
    clip_ms = _clip_millis(base64.b64decode("".join(_VIDEO_B64)))
    assert meta["DurationMillis"] == clip_ms, (
        f"VideoMetadata gave {meta['DurationMillis']!r} ms for a clip whose header says {clip_ms} ms"
    )
    assert celeb["Celebrities"] == [], f"a clip with nobody in it named {celeb['Celebrities']!r}"
    assert "NextToken" not in celeb, "a result with no celebrities still offered a NextToken"

    face = _done(rek.get_face_detection, face_job, _limit_s(ctx, 300.0, 60.0))
    assert face["JobStatus"] == "SUCCEEDED", f"the face job ended {face['JobStatus']!r}"

    crossed = _denied(lambda: rek.get_celebrity_recognition(JobId=face_job))
    assert crossed == ("ResourceNotFoundException", "Could not find JobId"), (
        f"GetCelebrityRecognition on a face detection JobId answered {crossed!r}"
    )
    forged = _denied(lambda: rek.get_celebrity_recognition(JobId=celeb_job, NextToken="not-a-real-token"))
    assert forged == ("InvalidPaginationTokenException", "Invalid pagination token"), (
        f"a NextToken the service never issued answered {forged!r}"
    )
    again = rek.get_celebrity_recognition(JobId=celeb_job)
    assert (again["JobStatus"], again["Celebrities"]) == ("SUCCEEDED", []), (
        f"the celebrity job read back as {again['JobStatus']!r} with {again['Celebrities']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
