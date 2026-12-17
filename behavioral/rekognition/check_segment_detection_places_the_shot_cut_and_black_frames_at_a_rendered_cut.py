"""segment-detection-places-the-shot-cut-and-black-frames-at-a-rendered-cut."""

from __future__ import annotations

import re
import subprocess
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "segment-detection-places-the-shot-cut-and-black-frames-at-a-rendered-cut"
GROUP = "video-analysis"
SERVICES = ["rekognition", "s3"]

_FPS = 25
_FRAME_MS = 1000 / _FPS
# Black for the first 4 s, then a hard cut to mid grey for the remaining 6 s.
_CUT_MS, _CLIP_MS = 4000, 10000
# A detected boundary may sit up to three frames from the rendered one.
_TOL_MS = 3 * _FRAME_MS
_KEY = "clips/hard-cut.mp4"
# A JobId is 1 to 64 characters of letters, digits, hyphens and underscores.
_JOB_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")


def _render(ctx) -> bytes:
    """A 320x240 H.264 MP4 holding one hard cut from black to grey at a known frame."""
    black_s, grey_s = _CUT_MS / 1000, (_CLIP_MS - _CUT_MS) / 1000
    graph = (
        f"color=c=black:s=320x240:r={_FPS}:d={black_s}[b];"
        f"color=c=0x808080:s=320x240:r={_FPS}:d={grey_s}[g];[b][g]concat=n=2:v=1[v]"
    )
    with tempfile.TemporaryDirectory() as work:
        out = Path(work) / "cut.mp4"
        made = subprocess.run(
            [
                "ffmpeg",
                "-hide_banner",
                "-loglevel",
                "error",
                "-y",
                "-filter_complex",
                graph,
                "-map",
                "[v]",
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-movflags",
                "+faststart",
                str(out),
            ],
            env=ctx.subprocess_env(),
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert made.returncode == 0, f"ffmpeg could not render the clip: {made.stderr[-400:]!r}"
        return out.read_bytes()


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove the clip and the bucket; NoSuchBucket alone means it is already gone."""
    try:
        keys = [{"Key": o["Key"]} for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _wind_down(ctx, rek, s3, bucket: str, jobs: list[str]) -> None:
    """Wait for each job reading the clip to end, then remove the clip and its bucket."""
    for job_id in jobs:
        _done(ctx, rek, job_id)
    _empty_and_delete(s3, bucket)


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 30 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 30.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 31.0


def _done(ctx, rek, job_id: str) -> dict:
    """The first GetSegmentDetection page once the job is no longer IN_PROGRESS."""
    budget_s = _budget_s(ctx, 900.0)
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        page = rek.get_segment_detection(JobId=job_id)
        if page["JobStatus"] != "IN_PROGRESS":
            return page
        if time.monotonic() > deadline:
            if _budget_spent(ctx):
                raise TimeoutError(
                    "run budget ended while the segment detection job was IN_PROGRESS"
                )
            raise AssertionError(f"segment detection job still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _segments(rek, job_id: str, first: dict) -> list[dict]:
    """Every segment of the finished job, following NextToken to the end."""
    found = list(first["Segments"])
    token = first.get("NextToken")
    for _ in range(50):
        if not token:
            return found
        page = rek.get_segment_detection(JobId=job_id, NextToken=token)
        found.extend(page["Segments"])
        token = page.get("NextToken")
    raise AssertionError("GetSegmentDetection still returned a NextToken after 50 pages")


def _brief(segs: list[dict]) -> list[tuple]:
    return [
        (
            (s.get("TechnicalCueSegment") or {}).get("Type", s["Type"]),
            s["StartTimestampMillis"],
            s["EndTimestampMillis"],
            s["StartFrameNumber"],
            s["EndFrameNumber"],
        )
        for s in segs
    ]


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Segment detection on a clip cut from black to grey at 4 s starts a shot within three frames
    of the cut, reports one BlackFrames cue over the black opening, ending where that shot begins,
    and covers the clip with contiguous shots.

    Reference: https://docs.aws.amazon.com/rekognition/latest/dg/segment-api.html
    """
    require_tools("ffmpeg")
    clip = _render(ctx)
    rek = ctx.client("rekognition")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-rek-vcut-").lower().replace("_", "-")[:63]
    where = {"Bucket": bucket}
    # us-east-1 refuses a LocationConstraint naming itself.
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**where)
    jobs: list[str] = []
    ctx.on_cleanup(lambda b=bucket: _wind_down(ctx, rek, s3, b, jobs))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=clip, ContentType="video/mp4")

    job_id = rek.start_segment_detection(
        Video={"S3Object": {"Bucket": bucket, "Name": _KEY}},
        SegmentTypes=["SHOT", "TECHNICAL_CUE"],
    )["JobId"]
    assert isinstance(job_id, str) and _JOB_ID.fullmatch(job_id), (
        f"StartSegmentDetection returned a job id of the wrong shape (length {len(str(job_id))})"
    )
    jobs.append(job_id)

    first = _done(ctx, rek, job_id)
    assert first["JobStatus"] == "SUCCEEDED", (
        f"segment detection ended {first['JobStatus']!r}: {first.get('StatusMessage')!r}"
    )
    length = first["VideoMetadata"][0]["DurationMillis"]
    assert abs(length - _CLIP_MS) <= 200, f"a {_CLIP_MS} ms clip was reported as {length!r} ms"
    segs = _segments(rek, job_id, first)
    seen = _brief(segs)

    shots = [s for s in segs if s["Type"] == "SHOT"]
    assert len(shots) >= 2, f"a clip with one hard cut yielded {len(shots)} shot(s): {seen!r}"
    assert [s["ShotSegment"]["Index"] for s in shots] == list(range(len(shots))), (
        f"shot indexes are not 0..n-1 in time order: {seen!r}"
    )
    starts = [s["StartTimestampMillis"] for s in shots]
    assert abs(starts[0]) <= _TOL_MS, f"the first shot does not open the clip: {seen!r}"
    assert abs(shots[-1]["EndTimestampMillis"] - length) <= 2 * _FRAME_MS, (
        f"the last shot does not reach the {length} ms end of the clip: {seen!r}"
    )
    for prev, nxt in zip(shots, shots[1:], strict=False):
        gap = nxt["StartFrameNumber"] - prev["EndFrameNumber"]
        assert gap in (0, 1), (
            f"shots are not contiguous at frame {prev['EndFrameNumber']}: {seen!r}"
        )
    near_cut = [s for s in starts if abs(s - _CUT_MS) <= _TOL_MS]
    assert near_cut, f"no shot starts within three frames of the {_CUT_MS} ms cut: {seen!r}"

    cues = [s for s in segs if s["Type"] == "TECHNICAL_CUE"]
    black = [s for s in cues if s["TechnicalCueSegment"]["Type"] == "BlackFrames"]
    assert len(black) == 1, f"one black opening should give one BlackFrames cue: {seen!r}"
    span = (black[0]["StartTimestampMillis"], black[0]["EndTimestampMillis"])
    assert span[0] <= _TOL_MS and abs(span[1] - _CUT_MS) <= _TOL_MS, (
        f"the BlackFrames cue spans {span!r} ms, not the 0-{_CUT_MS} ms black opening: {seen!r}"
    )
    # Frame-independent order: the shot holding the first grey frame starts no earlier than one
    # frame before the black cue ends.
    grey = int(_CUT_MS / _FRAME_MS)
    holder = [s for s in shots if s["StartFrameNumber"] <= grey <= s["EndFrameNumber"]]
    assert len(holder) == 1, f"frame {grey} is not in exactly one shot: {seen!r}"
    assert holder[0]["StartTimestampMillis"] >= span[1] - _FRAME_MS, (
        f"the shot holding frame {grey} starts before the BlackFrames cue ends: {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
