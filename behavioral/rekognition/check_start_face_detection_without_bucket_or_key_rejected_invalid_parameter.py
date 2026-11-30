"""start-face-detection-without-bucket-or-key-rejected-invalid-parameter."""
from __future__ import annotations

import base64
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-face-detection-without-bucket-or-key-rejected-invalid-parameter"
GROUP = "rejected"
SERVICES = ["rekognition"]

# A 2 s, 320x240, 10 frame/s H.264 MP4 of one flat colour: no face in any frame.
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
_KEY = "flat-colour.mp4"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call was accepted: {answer!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s, reserve_s):
    """Seconds a wait may take: ``cap_s``, held under what the runner still allows."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - reserve_s))


def _job_settled(rek, job_id, budget_s):
    """Poll GetFaceDetection until the job leaves IN_PROGRESS; raise when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = rek.get_face_detection(JobId=job_id)
        if answer["JobStatus"] != "IN_PROGRESS":
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"face detection job still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)


def _clip_millis(clip: bytes) -> int:
    """The clip's length in ms, from the duration and timescale of its mdhd box."""
    box = clip.find(b"mdhd")
    timescale, duration = struct.unpack(">II", clip[box + 16:box + 24])
    return round(duration * 1000 / timescale)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartFaceDetection refuses a Video with no S3Object, an S3Object with no Bucket and one with
    no Name, each with InvalidParameterException and its own message; the complete reference starts
    a job that succeeds and reports the clip's own codec, size, rate and duration with no faces.
    """
    s3 = ctx.client("s3")
    rek = ctx.client("rekognition")
    bucket = ctx.unique_name("sim2real-rek-facevid-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=base64.b64decode("".join(_VIDEO_B64)))
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=_KEY), "NoSuchBucket"))

    no_location = _refusal(lambda: rek.start_face_detection(Video={}))
    assert no_location == ("InvalidParameterException", "S3 location of input video file not specified."), (
        f"a Video without S3Object answered {no_location!r}"
    )
    no_bucket = _refusal(lambda: rek.start_face_detection(Video={"S3Object": {"Name": _KEY}}))
    assert no_bucket == (
        "InvalidParameterException",
        "The bucket name parameter must be specified when requesting an object's metadata",
    ), f"an S3Object without Bucket answered {no_bucket!r}"
    no_key = _refusal(lambda: rek.start_face_detection(Video={"S3Object": {"Bucket": bucket}}))
    assert no_key == (
        "InvalidParameterException",
        "The key parameter must be specified when requesting an object's metadata",
    ), f"an S3Object without Name answered {no_key!r}"

    # The legal neighbour: the same object named by both Bucket and Name.
    job_id = rek.start_face_detection(Video={"S3Object": {"Bucket": bucket, "Name": _KEY}})["JobId"]
    # Registered after the bucket's teardown, so it runs first: the bucket outlives the job.
    ctx.on_cleanup(lambda: _job_settled(rek, job_id, _budget_s(ctx, 300.0, 20.0)))

    result = _job_settled(rek, job_id, _budget_s(ctx, 600.0, 90.0))
    assert result["JobStatus"] == "SUCCEEDED", (
        f"the complete reference ended {result['JobStatus']!r}: {result.get('StatusMessage')!r}"
    )
    meta = result["VideoMetadata"]
    seen = (meta["Codec"], meta["FrameWidth"], meta["FrameHeight"], meta["FrameRate"])
    assert seen == ("h264", 320, 240, 10.0), (
        f"VideoMetadata (codec, width, height, rate) was {seen!r}, expected the clip's own values"
    )
    clip_ms = _clip_millis(base64.b64decode("".join(_VIDEO_B64)))
    assert meta["DurationMillis"] == clip_ms, (
        f"VideoMetadata gave {meta['DurationMillis']!r} ms for a clip whose header says {clip_ms} ms"
    )
    assert result["Faces"] == [], f"a flat-colour clip reported faces: {result['Faces']!r}"
    assert result["Video"] == {"S3Object": {"Bucket": bucket, "Name": _KEY}}, (
        f"the job names video {result.get('Video')!r}, not the object it was started on"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
