"""get-content-moderation-label-job-id-rejected."""
from __future__ import annotations

import base64
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-content-moderation-label-job-id-rejected"
GROUP = "data-plane"
SERVICES = ["rekognition"]

# A 2 s, 5 fps, 320x240 H.264 MP4 of one flat colour: nothing in it can be moderated.
_SLATE_MP4 = base64.b64decode(
    "AAAAIGZ0eXBpc29tAAACAGlzb21pc28yYXZjMW1wNDEAAAMqbW9vdgAAAGxtdmhkAAAAAAAAAAAAAAAAAAAD6AAA"
    "B9AAAQAAAQAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAgAAAnl0cmFrAAAAXHRraGQAAAADAAAAAAAAAAAAAAABAAAAAAAAB9AAAAAAAAAAAAAA"
    "AAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAAUAAAADwAAAAAAAkZWR0cwAAABxlbHN0"
    "AAAAAAAAAAEAAAfQAAAAAAABAAAAAAHxbWRpYQAAACBtZGhkAAAAAAAAAAAAAAAAAAAoAAAAUABVxAAAAAAALWhk"
    "bHIAAAAAAAAAAHZpZGUAAAAAAAAAAAAAAABWaWRlb0hhbmRsZXIAAAABnG1pbmYAAAAUdm1oZAAAAAEAAAAAAAAA"
    "AAAAACRkaW5mAAAAHGRyZWYAAAAAAAAAAQAAAAx1cmwgAAAAAQAAAVxzdGJsAAAAvHN0c2QAAAAAAAAAAQAAAKxh"
    "dmMxAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAUAA8ABIAAAASAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAGP//AAAAMmF2Y0MBQsAW/+EAGWdCwBamEQUH7ARAAAADAEAAAAMCg8WLhGABAAZoyEIPLIAA"
    "AAAQcGFzcAAAAAEAAAABAAAAFGJ0cnQAAAAAAAAPZAAABYwAAAAYc3R0cwAAAAAAAAABAAAACgAACAAAAAAUc3Rz"
    "cwAAAAAAAAABAAAAAQAAABxzdHNjAAAAAAAAAAEAAAABAAAACgAAAAEAAAA8c3RzegAAAAAAAAAAAAAACgAAAPgA"
    "AAALAAAADAAAAAwAAAAMAAAADAAAAAwAAAAMAAAADAAAAAwAAAAUc3RjbwAAAAAAAAABAAADWgAAAD11ZHRhAAAA"
    "NW1ldGEAAAAAAAAAIWhkbHIAAAAAAAAAAG1kaXJhcHBsAAAAAAAAAAAAAAAACGlsc3QAAAAIZnJlZQAAAWttZGF0"
    "AAAA9GWIggI+IxQABD5jgACHtHAAEOm+++++++++++++++++++uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu"
    "uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu"
    "uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu"
    "uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuvAAAAAHQZocBHwCWwAAAAhB"
    "mioBHwCWwAAAAAhBmjsBHwCWwAAAAAhBmkkAR8AlsAAAAAhBmllAR8AlsAAAAAhBmmmAR8AlsAAAAAhBmnnAR8Al"
    "sAAAAAhBmoiAEPAJbAAAAAhBmpiQP8AlsA=="
)
_WIDTH, _HEIGHT = 320, 240
_FOREIGN_TOKEN = "bm90LWEtdG9rZW4"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _finished(read, job_id, budget_s):
    """Read ``job_id`` until its JobStatus leaves IN_PROGRESS; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        resp = read(JobId=job_id)
        if resp["JobStatus"] != "IN_PROGRESS":
            return resp
        if time.monotonic() > deadline:
            raise AssertionError(f"job still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)


def _drop_bucket(s3, bucket):
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        for obj in listed:
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _clip_millis(clip: bytes) -> int:
    """The clip's length in ms, from the duration and timescale of its mdhd box."""
    box = clip.find(b"mdhd")
    timescale, duration = struct.unpack(">II", clip[box + 16:box + 24])
    return round(duration * 1000 / timescale)


@tags(
    "axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """A content moderation job on a flat-colour video succeeds with no labels and its frame size.
    Its job id and a label detection job id are not interchangeable between the two Get calls,
    and a pagination token the service never issued is refused.
    """
    s3 = ctx.client("s3")
    rek = ctx.client("rekognition")
    bucket = ctx.unique_name("sim2real-behav-rekmod-").lower()
    config = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **config)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="slate.mp4", Body=_SLATE_MP4, ContentType="video/mp4")
    video = {"S3Object": {"Bucket": bucket, "Name": "slate.mp4"}}

    moderation_job = rek.start_content_moderation(Video=video)["JobId"]
    label_job = rek.start_label_detection(Video=video)["JobId"]
    budget = min(600.0, ctx.time_left() - 30.0)

    done = _finished(rek.get_content_moderation, moderation_job, budget)
    assert done["JobStatus"] == "SUCCEEDED", (
        f"moderation of a valid H.264 video ended {done['JobStatus']!r}: "
        f"{done.get('StatusMessage')!r}")
    assert done["ModerationLabels"] == [], (
        f"a flat-colour video got labels {done['ModerationLabels']!r}")
    meta = done["VideoMetadata"]
    seen = (meta["FrameWidth"], meta["FrameHeight"], meta["Codec"])
    assert seen == (_WIDTH, _HEIGHT, "h264"), f"VideoMetadata was {meta!r}"
    clip_ms = _clip_millis(_SLATE_MP4)
    assert meta["DurationMillis"] == clip_ms, (
        f"VideoMetadata gave {meta['DurationMillis']!r} ms for a clip whose header says {clip_ms} ms"
    )
    assert done["GetRequestMetadata"] == {"SortBy": "TIMESTAMP", "AggregateBy": "TIMESTAMPS"}, (
        f"defaults reported as {done['GetRequestMetadata']!r}")

    labels = _finished(rek.get_label_detection, label_job, budget)
    assert labels["JobStatus"] == "SUCCEEDED", (
        f"label detection on the same video ended {labels['JobStatus']!r}")

    got = _refusal(lambda: rek.get_content_moderation(JobId=label_job))
    assert got == ("ResourceNotFoundException", "Could not find JobId"), (
        f"GetContentModeration with a label detection job id answered {got!r}")
    got = _refusal(lambda: rek.get_label_detection(JobId=moderation_job))
    assert got == ("ResourceNotFoundException", "Could not find JobId"), (
        f"GetLabelDetection with a content moderation job id answered {got!r}")
    got = _refusal(
        lambda: rek.get_content_moderation(JobId=moderation_job, NextToken=_FOREIGN_TOKEN))
    assert got == ("InvalidPaginationTokenException", "Invalid pagination token"), (
        f"a token the service never issued answered {got!r}")

    again = rek.get_content_moderation(JobId=moderation_job)
    assert (again["JobStatus"], again["ModerationLabels"]) == ("SUCCEEDED", []), (
        f"the moderation job read back as {again['JobStatus']!r} "
        f"with {again['ModerationLabels']!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
