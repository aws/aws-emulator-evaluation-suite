"""segment-detection-reports-rendered-clip-metadata."""
from __future__ import annotations

import struct
import subprocess
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "segment-detection-reports-rendered-clip-metadata"
GROUP = "video-analysis"
SERVICES = ["rekognition"]

_WIDTH, _HEIGHT, _FPS, _SECONDS = 352, 288, 15, 3
_TYPES = {"SHOT", "TECHNICAL_CUE"}


def _clip(ctx) -> bytes:
    """A black-then-grey H.264 MP4 of known size, frame rate and length."""
    size = f"{_WIDTH}x{_HEIGHT}"
    half = _SECONDS / 2
    graph = (f"color=c=black:s={size}:d={half}:r={_FPS}[a];"
             f"color=c=gray:s={size}:d={half}:r={_FPS}[b];[a][b]concat=n=2:v=1[v]")
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "cut.mp4"
        made = subprocess.run(
            ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-filter_complex", graph,
             "-map", "[v]", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-movflags", "+faststart",
             str(path)],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
        )
        assert made.returncode == 0, f"ffmpeg did not produce the clip: {made.stderr[-400:]!r}"
        return path.read_bytes()


def _new_bucket(ctx, s3, name: str) -> None:
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})


def _remove_bucket(s3, name: str) -> None:
    """Empty and delete the bucket; NoSuchBucket alone means it is already gone."""
    try:
        objs = [{"Key": o["Key"]} for o in s3.list_objects_v2(Bucket=name).get("Contents", [])]
        if objs:
            s3.delete_objects(Bucket=name, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _terminal(ctx, rek, job_id: str) -> dict:
    """GetSegmentDetection until the job is no longer IN_PROGRESS, within the check's time."""
    left = ctx.time_left()
    budget_s = min(600.0, (left - 30.0) if left is not None else 600.0)
    stop_at = time.monotonic() + budget_s
    nap = 1.0
    while True:
        seen = rek.get_segment_detection(JobId=job_id)
        if seen["JobStatus"] != "IN_PROGRESS":
            return seen
        if time.monotonic() > stop_at:
            raise AssertionError(f"segment job still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(nap)
        nap = min(nap * 1.5, 2.0)


def _clip_millis(clip: bytes) -> int:
    """The clip's length in ms, from the duration and timescale of its mdhd box."""
    box = clip.find(b"mdhd")
    timescale, duration = struct.unpack(">II", clip[box + 16:box + 24])
    return round(duration * 1000 / timescale)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A finished segment-detection job reports the stored clip's own frame size, rate and
    length, echoes the segment types requested, and places every segment inside the clip.

    Reference: https://docs.aws.amazon.com/rekognition/latest/dg/segments.html
    """
    require_tools("ffmpeg")
    data = _clip(ctx)
    rek = ctx.client("rekognition")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-rekseg-").lower().replace("_", "-")[:63]
    _new_bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda b=bucket: _remove_bucket(s3, b))
    s3.put_object(Bucket=bucket, Key="cut.mp4", Body=data, ContentType="video/mp4")

    job_id = rek.start_segment_detection(
        Video={"S3Object": {"Bucket": bucket, "Name": "cut.mp4"}},
        SegmentTypes=sorted(_TYPES), JobTag="sim2real-segments",
    )["JobId"]
    ctx.on_cleanup(lambda j=job_id: _terminal(ctx, rek, j))

    result = _terminal(ctx, rek, job_id)
    assert result["JobStatus"] == "SUCCEEDED", (
        f"segment job ended {result['JobStatus']!r}: {result.get('StatusMessage')!r}"
    )
    assert result["JobId"] == job_id and result["JobTag"] == "sim2real-segments", (
        f"the result names job/tag {result.get('JobId') == job_id!r}/{result.get('JobTag')!r}"
    )

    meta = result["VideoMetadata"]
    assert len(meta) == 1, f"one video stream was rendered, VideoMetadata holds {len(meta)}"
    dims = (meta[0]["FrameWidth"], meta[0]["FrameHeight"], meta[0]["Codec"])
    assert dims == (_WIDTH, _HEIGHT, "h264"), f"frame size and codec reported as {dims!r}"
    assert abs(meta[0]["FrameRate"] - _FPS) < 0.01, f"frame rate reported as {meta[0]['FrameRate']!r}"
    length = meta[0]["DurationMillis"]
    clip_ms = _clip_millis(data)
    assert abs(length - clip_ms) <= 200, f"a clip whose header says {clip_ms} ms reported {length!r} ms"

    selected = {s["Type"] for s in result["SelectedSegmentTypes"]}
    assert selected == _TYPES, f"SelectedSegmentTypes echoed {sorted(selected)!r}"
    assert result["Segments"], f"a clip cut from black to grey yielded no segments: {result!r}"
    for seg in result["Segments"]:
        assert seg["Type"] in _TYPES, f"a segment of unrequested type {seg['Type']!r} came back"
        span = (seg["StartTimestampMillis"], seg["EndTimestampMillis"])
        assert 0 <= span[0] <= span[1] <= length, f"segment {span!r} lies outside a {length} ms clip"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
