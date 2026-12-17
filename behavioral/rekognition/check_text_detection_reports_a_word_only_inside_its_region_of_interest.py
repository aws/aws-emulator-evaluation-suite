"""text-detection-reports-a-word-only-inside-its-region-of-interest."""

from __future__ import annotations

import io
import re
import subprocess
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "text-detection-reports-a-word-only-inside-its-region-of-interest"
GROUP = "video-analysis"
SERVICES = ["rekognition", "s3"]

_WORD = "KESTREL42"
_SIZE = (320, 240)
_FPS = 25
# The word is drawn from 3 s to 6 s of a 10 s clip; the frames before and after are blank.
_SHOW_FROM_MS, _SHOW_UNTIL_MS, _CLIP_MS = 3000, 6000, 10000
# A sighting's timestamp may fall one frame outside the drawn window.
_SLACK_MS = 1000 // _FPS
_KEY = "clips/word.mp4"
# A JobId is 1 to 64 characters of letters, digits, hyphens and underscores.
_JOB_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
# Relative boxes: a band across the frame's middle holds the centred word, the top fifth holds none.
_HOLDS_WORD = {"Left": 0.0, "Top": 0.25, "Width": 1.0, "Height": 0.5}
_MISSES_WORD = {"Left": 0.0, "Top": 0.0, "Width": 1.0, "Height": 0.2}


def _frame_png(text: str | None) -> bytes:
    """One white frame, carrying ``text`` in large black type when given."""
    from PIL import Image, ImageDraw, ImageFont

    frame = Image.new("RGB", _SIZE, "white")
    if text:
        font = ImageFont.load_default(size=52)
        draw = ImageDraw.Draw(frame)
        left, top, right, bottom = draw.textbbox((0, 0), text, font=font)
        origin = ((_SIZE[0] - (right - left)) // 2 - left, (_SIZE[1] - (bottom - top)) // 2 - top)
        draw.text(origin, text, fill="black", font=font)
    out = io.BytesIO()
    frame.save(out, format="PNG")
    return out.getvalue()


def _render(ctx) -> bytes:
    """An H.264 MP4: blank, then the word, then blank again, cut at whole seconds."""
    pieces = [
        (None, _SHOW_FROM_MS),
        (_WORD, _SHOW_UNTIL_MS - _SHOW_FROM_MS),
        (None, _CLIP_MS - _SHOW_UNTIL_MS),
    ]
    with tempfile.TemporaryDirectory() as work:
        args = ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y"]
        for n, (text, span_ms) in enumerate(pieces):
            still = Path(work) / f"still{n}.png"
            still.write_bytes(_frame_png(text))
            args += [
                "-loop",
                "1",
                "-framerate",
                str(_FPS),
                "-t",
                f"{span_ms / 1000:.3f}",
                "-i",
                str(still),
            ]
        joined = "".join(f"[{n}:v]" for n in range(len(pieces)))
        out = Path(work) / "word.mp4"
        args += [
            "-filter_complex",
            f"{joined}concat=n={len(pieces)}:v=1[v]",
            "-map",
            "[v]",
            "-r",
            str(_FPS),
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-movflags",
            "+faststart",
            str(out),
        ]
        made = subprocess.run(
            args, env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120
        )
        assert made.returncode == 0, f"ffmpeg could not render the clip: {made.stderr[-400:]!r}"
        return out.read_bytes()


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object and then the bucket; NoSuchBucket means it is already gone."""
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        if listed:
            s3.delete_objects(
                Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]}
            )
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _release(ctx, rek, s3, bucket: str, jobs: list[str]) -> None:
    """Let every job reading the clip finish, then delete the clip and its bucket."""
    for job_id in jobs:
        _settled(ctx, rek, job_id)
    _drop_bucket(s3, bucket)


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 30 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 30.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 31.0


def _settled(ctx, rek, job_id: str) -> dict:
    """The first GetTextDetection page once the job has left IN_PROGRESS."""
    budget_s = _budget_s(ctx, 900.0)
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        page = rek.get_text_detection(JobId=job_id)
        if page["JobStatus"] != "IN_PROGRESS":
            return page
        if time.monotonic() > deadline:
            if _budget_spent(ctx):
                raise TimeoutError("run budget ended while the text detection job was IN_PROGRESS")
            raise AssertionError(f"text detection job still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _all_detections(rek, job_id: str, first: dict) -> list[dict]:
    """Every TextDetections entry of the finished job, following NextToken to the end."""
    found = list(first["TextDetections"])
    token = first.get("NextToken")
    for _ in range(50):
        if not token:
            return found
        page = rek.get_text_detection(JobId=job_id, NextToken=token)
        found.extend(page["TextDetections"])
        token = page.get("NextToken")
    raise AssertionError("GetTextDetection still returned a NextToken after 50 pages")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """RegionsOfInterest limits video text detection to the regions given: the same clip read
    through a band holding the drawn word reports it, read through a band above it reports none.

    Reference: https://docs.aws.amazon.com/rekognition/latest/dg/text-detecting-video-procedure.html
    """
    require_tools("ffmpeg")
    clip = _render(ctx)
    rek = ctx.client("rekognition")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-rek-vroi-").lower().replace("_", "-")[:63]
    where = {"Bucket": bucket}
    # us-east-1 refuses a LocationConstraint naming itself.
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**where)
    jobs: list[str] = []
    ctx.on_cleanup(lambda b=bucket: _release(ctx, rek, s3, b, jobs))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=clip, ContentType="video/mp4")

    video = {"S3Object": {"Bucket": bucket, "Name": _KEY}}
    inside = rek.start_text_detection(
        Video=video,
        Filters={"RegionsOfInterest": [{"BoundingBox": _HOLDS_WORD}]},
    )["JobId"]
    jobs.append(inside)
    above = rek.start_text_detection(
        Video=video,
        Filters={"RegionsOfInterest": [{"BoundingBox": _MISSES_WORD}]},
    )["JobId"]
    jobs.append(above)
    for label, job in (("band holding the word", inside), ("band above it", above)):
        assert isinstance(job, str) and _JOB_ID.fullmatch(job), (
            f"the job for the {label} has an id of the wrong shape (length {len(str(job))})"
        )
    assert inside != above, "two StartTextDetection calls returned the same job id"

    held = _settled(ctx, rek, inside)
    assert held["JobStatus"] == "SUCCEEDED", (
        f"the job reading the middle band ended {held['JobStatus']!r}: {held.get('StatusMessage')!r}"
    )
    found = _all_detections(rek, inside, held)
    read = sorted(
        {d["TextDetection"]["DetectedText"] for d in found if d["TextDetection"]["Type"] == "WORD"}
    )
    assert read == [_WORD], f"the band holding {_WORD!r} read {read!r}"
    stray = [
        d["Timestamp"]
        for d in found
        if not _SHOW_FROM_MS - _SLACK_MS <= d["Timestamp"] <= _SHOW_UNTIL_MS + _SLACK_MS
    ]
    assert not stray, f"text inside the band was reported at {stray!r} ms, outside the shown window"

    missed = _settled(ctx, rek, above)
    assert missed["JobStatus"] == "SUCCEEDED", (
        f"the job reading the top band ended {missed['JobStatus']!r}: {missed.get('StatusMessage')!r}"
    )
    elsewhere = _all_detections(rek, above, missed)
    assert elsewhere == [], (
        "a band above the word reported text: "
        f"{sorted({d['TextDetection']['DetectedText'] for d in elsewhere})!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
