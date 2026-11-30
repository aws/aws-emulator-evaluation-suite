"""start-segment-detection-reused-token-other-types-rejected."""
from __future__ import annotations

import subprocess
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "start-segment-detection-reused-token-other-types-rejected"
GROUP = "idempotency"
SERVICES = ["rekognition"]

_TERMINAL = ("SUCCEEDED", "FAILED")


def _render_clip(workdir: str) -> bytes:
    """A 320x240 H.264 MP4, four seconds of moving test pattern then three of black frames,
    rendered locally so both shot and technical-cue detection have segments to report."""
    out = Path(workdir) / "clip.mp4"
    proc = subprocess.run(
        ["ffmpeg", "-hide_banner", "-loglevel", "error",
         "-f", "lavfi", "-i", "testsrc=duration=4:size=320x240:rate=12",
         "-f", "lavfi", "-i", "color=c=black:size=320x240:rate=12:duration=3",
         "-filter_complex", "[0:v][1:v]concat=n=2:v=1[v]", "-map", "[v]", "-c:v", "libx264",
         "-pix_fmt", "yuv420p", "-movflags", "+faststart", "-y", str(out)],
        capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, f"ffmpeg could not render the clip: {proc.stderr[-400:]!r}"
    return out.read_bytes()


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted, answering {result!r}")


def _settle(rek, job_id: str, budget_s: float) -> dict:
    """GetSegmentDetection once the job is SUCCEEDED or FAILED; reads back off from 2 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        page = rek.get_segment_detection(JobId=job_id, MaxResults=100)
        if page["JobStatus"] in _TERMINAL:
            return page
        if time.monotonic() + pause > deadline:
            raise AssertionError(
                f"segment job still {page['JobStatus']!r} when its {budget_s:.0f}s wait ran out"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _wait_budget(ctx) -> float:
    left = ctx.time_left()
    return 240.0 if left is None else max(left - 20.0, 1.0)


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Reusing a StartSegmentDetection ClientRequestToken with other SegmentTypes is refused, while
    the identical request returns the original JobId and the original job keeps its own types.
    """
    require_tools("ffmpeg")
    s3 = ctx.client("s3")
    rek = ctx.client("rekognition")

    with tempfile.TemporaryDirectory() as workdir:
        clip = _render_clip(workdir)

    bucket = ctx.unique_name("sim2real-rek-seg-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="clip.mp4", Body=clip, ContentType="video/mp4")
    video = {"S3Object": {"Bucket": bucket, "Name": "clip.mp4"}}

    token = ctx.unique_name("seg-token-").replace("_", "-")[:64]
    started: list[str] = []
    # Runs before the bucket's delete: no job may still be reading the clip when it goes.
    ctx.on_cleanup(lambda: [_settle(rek, j, _wait_budget(ctx)) for j in started])

    first = rek.start_segment_detection(Video=video, SegmentTypes=["SHOT"], ClientRequestToken=token)
    started.append(first["JobId"])

    again = rek.start_segment_detection(Video=video, SegmentTypes=["SHOT"], ClientRequestToken=token)
    assert again["JobId"] == first["JobId"], (
        f"the identical request under the same token answered a different JobId: "
        f"{again['JobId']!r} vs {first['JobId']!r}"
    )

    code, message = _refusal(lambda: rek.start_segment_detection(
        Video=video, SegmentTypes=["TECHNICAL_CUE"], ClientRequestToken=token))
    assert code == "IdempotentParameterMismatchException", (
        f"reusing the token with other SegmentTypes answered code {code!r}"
    )
    # The message quotes the caller's token between fixed wording; only the wording is graded.
    assert message.startswith("The ClientRequestToken: '") and message.endswith(
        "' you have supplied is already in use."
    ), f"reusing the token with other SegmentTypes answered message {message!r}"

    other = rek.start_segment_detection(
        Video=video, SegmentTypes=["TECHNICAL_CUE"], ClientRequestToken=f"{token[:58]}-other")
    started.append(other["JobId"])
    assert other["JobId"] != first["JobId"], (
        f"a fresh token for the TECHNICAL_CUE request answered the first job's id {other['JobId']!r}"
    )

    shot = _settle(rek, first["JobId"], _wait_budget(ctx))
    assert shot["JobStatus"] == "SUCCEEDED", (
        f"the SHOT job ended {shot['JobStatus']!r}: {shot.get('StatusMessage')!r}"
    )
    shot_types = sorted(t["Type"] for t in shot["SelectedSegmentTypes"])
    assert shot_types == ["SHOT"], f"the token's job ran segment types {shot_types!r}, not ['SHOT']"
    shot_seen = sorted({s["Type"] for s in shot["Segments"]})
    assert shot_seen == ["SHOT"], (
        f"the SHOT job reported segment types {shot_seen!r} over "
        f"{len(shot['Segments'])} segments, not ['SHOT']"
    )

    cue = _settle(rek, other["JobId"], _wait_budget(ctx))
    assert cue["JobStatus"] == "SUCCEEDED", (
        f"the TECHNICAL_CUE job ended {cue['JobStatus']!r}: {cue.get('StatusMessage')!r}"
    )
    cue_types = sorted(t["Type"] for t in cue["SelectedSegmentTypes"])
    assert cue_types == ["TECHNICAL_CUE"], (
        f"the fresh token's job ran segment types {cue_types!r}, not ['TECHNICAL_CUE']"
    )
    cue_seen = sorted({s["Type"] for s in cue["Segments"]})
    assert cue_seen == ["TECHNICAL_CUE"], (
        f"the TECHNICAL_CUE job reported segment types {cue_seen!r} over "
        f"{len(cue['Segments'])} segments, not ['TECHNICAL_CUE']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
