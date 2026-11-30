"""start-segment-detection-repeated-segment-type-rejected-invalid-parameter."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-segment-detection-repeated-segment-type-rejected-invalid-parameter"
GROUP = "rejected"
SERVICES = ["rekognition"]

# Two seconds of one flat colour, H.264 in MP4, 320x240 at 10 frame/s: a single camera shot.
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
_OBJECT = "single-shot.mp4"


def _rejection(call):
    """Error code and message ``call`` is refused with; an accepted call raises."""
    try:
        reply = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted where a refusal was expected: {reply!r}")


def _swallow_missing(delete, *codes):
    def go():
        try:
            delete()
        except ClientError as err:
            if err.response["Error"]["Code"] not in codes:
                raise

    return go


def _wait_s(ctx, ceiling_s, spare_s):
    """A wait bounded by ``ceiling_s`` and by the runner's remaining time minus ``spare_s``."""
    remaining = ctx.time_left()
    return ceiling_s if remaining is None else max(10.0, min(ceiling_s, remaining - spare_s))


def _finished(rek, job_id, wait_s):
    """GetSegmentDetection once the job is no longer IN_PROGRESS, within ``wait_s`` seconds."""
    stop_at = time.monotonic() + wait_s
    while True:
        page = rek.get_segment_detection(JobId=job_id)
        if page["JobStatus"] != "IN_PROGRESS":
            return page
        if time.monotonic() > stop_at:
            raise AssertionError(f"segment job was still IN_PROGRESS after {wait_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartSegmentDetection refuses a SegmentTypes list naming one type twice with
    InvalidParameterException; two distinct types are accepted and both are selected, and the
    same type named once detects only SHOT segments spanning the clip's two seconds from frame 0.
    """
    s3 = ctx.client("s3")
    rek = ctx.client("rekognition")
    bucket = ctx.unique_name("sim2real-rek-segvid-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_swallow_missing(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_OBJECT, Body=base64.b64decode("".join(_VIDEO_B64)))
    ctx.on_cleanup(_swallow_missing(lambda: s3.delete_object(Bucket=bucket, Key=_OBJECT), "NoSuchBucket"))
    video = {"S3Object": {"Bucket": bucket, "Name": _OBJECT}}

    for repeated in (["SHOT", "SHOT"], ["TECHNICAL_CUE", "TECHNICAL_CUE"]):
        got = _rejection(lambda types=repeated: rek.start_segment_detection(Video=video, SegmentTypes=types))
        assert got == ("InvalidParameterException", "Request has invalid parameters"), (
            f"SegmentTypes {repeated!r} answered {got!r}"
        )

    pair_id = rek.start_segment_detection(Video=video, SegmentTypes=["SHOT", "TECHNICAL_CUE"])["JobId"]
    # Runs before the object and bucket teardowns: nothing is removed under a running job.
    ctx.on_cleanup(lambda: _finished(rek, pair_id, _wait_s(ctx, 300.0, 20.0)))
    job_id = rek.start_segment_detection(Video=video, SegmentTypes=["SHOT"])["JobId"]
    ctx.on_cleanup(lambda: _finished(rek, job_id, _wait_s(ctx, 300.0, 20.0)))

    pair = _finished(rek, pair_id, _wait_s(ctx, 600.0, 90.0))
    assert pair["JobStatus"] == "SUCCEEDED", (
        f"the two-type request ended {pair['JobStatus']!r}: {pair.get('StatusMessage')!r}"
    )
    both = sorted(entry["Type"] for entry in pair["SelectedSegmentTypes"])
    assert both == ["SHOT", "TECHNICAL_CUE"], f"SelectedSegmentTypes named {both!r}, expected SHOT and TECHNICAL_CUE"
    pair_kinds = {seg["Type"] for seg in pair["Segments"]}
    assert "SHOT" in pair_kinds and pair_kinds <= {"SHOT", "TECHNICAL_CUE"}, (
        f"the two-type request returned segments of types {sorted(pair_kinds)!r}"
    )

    page = _finished(rek, job_id, _wait_s(ctx, 600.0, 90.0))
    assert page["JobStatus"] == "SUCCEEDED", (
        f"the single-type request ended {page['JobStatus']!r}: {page.get('StatusMessage')!r}"
    )
    selected = [entry["Type"] for entry in page["SelectedSegmentTypes"]]
    assert selected == ["SHOT"], f"SelectedSegmentTypes named {selected!r}, expected only SHOT"
    segments = page["Segments"]
    assert segments, "a two-second clip produced no SHOT segment"
    kinds = sorted({seg["Type"] for seg in segments})
    assert kinds == ["SHOT"], f"segments of types {kinds!r} came back for a SHOT-only request"
    first = min(seg["StartTimestampMillis"] for seg in segments)
    last = max(seg["EndTimestampMillis"] for seg in segments)
    length = page["VideoMetadata"][0]["DurationMillis"]
    assert first == 0 and last <= length, (
        f"shots span {first}..{last} ms, expected a start at 0 and no end past the {length} ms clip"
    )
    durations = [(seg["DurationMillis"], seg["EndTimestampMillis"] - seg["StartTimestampMillis"]) for seg in segments]
    assert all(given == derived for given, derived in durations), (
        f"DurationMillis disagrees with End minus Start: {durations!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
