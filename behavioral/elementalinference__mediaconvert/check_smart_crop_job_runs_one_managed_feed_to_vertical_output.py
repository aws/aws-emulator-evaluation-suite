"""smart-crop-job-runs-one-managed-feed-to-vertical-output."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "smart-crop-job-runs-one-managed-feed-to-vertical-output"
GROUP = "smart-features"
SERVICES = ["elementalinference", "mediaconvert"]

_OUT_W, _OUT_H = 360, 640
_TERMINAL = ("COMPLETE", "ERROR", "CANCELED")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _striped_clip(ffmpeg: str) -> bytes:
    """A 3 s 640x360 H.264 clip of vertical stripes, 16 px at luma 120 then 16 px at luma 220."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "wide.mp4")
        subprocess.run(
            [ffmpeg, "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi",
             "-i", "color=c=gray:s=640x360:r=25:d=3",
             "-vf", "geq=lum='if(lt(mod(X,32),16),120,220)':cb=128:cr=128",
             "-c:v", "libx264", "-pix_fmt", "yuv420p", path],
            check=True, capture_output=True, timeout=120,
        )
        with open(path, "rb") as fh:
            return fh.read()


def _picture(ffmpeg: str, data: bytes) -> tuple[float, int]:
    """(mean luma of the top 100 rows, stripe edges along the middle row) of the frame at 1 s.

    A letterboxed render has a black top band; a render that keeps the source's aspect has
    stripes widened by the vertical scale, so far fewer edges than a squeezed full-width render.
    """
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "frame.mp4")
        with open(path, "wb") as fh:
            fh.write(data)
        res = subprocess.run(
            [ffmpeg, "-v", "error", "-ss", "1", "-i", path, "-frames:v", "1",
             "-f", "rawvideo", "-pix_fmt", "gray", "-"],
            check=True, capture_output=True, timeout=60,
        )
    luma = res.stdout
    assert len(luma) == _OUT_W * _OUT_H, f"decoded frame holds {len(luma)} luma samples"
    top = luma[:100 * _OUT_W]
    mid = luma[(_OUT_H // 2) * _OUT_W:(_OUT_H // 2 + 1) * _OUT_W]
    bright = [v > 170 for v in mid]
    return sum(top) / len(top), sum(a != b for a, b in zip(bright, bright[1:]))


def _frame_size(ffprobe: str, data: bytes) -> tuple[int, int]:
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "out.mp4")
        with open(path, "wb") as fh:
            fh.write(data)
        res = subprocess.run(
            [ffprobe, "-v", "error", "-select_streams", "v:0", "-show_entries",
             "stream=width,height", "-of", "json", path],
            check=True, capture_output=True, text=True, timeout=60,
        )
    stream = json.loads(res.stdout)["streams"][0]
    return int(stream["width"]), int(stream["height"])


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    for page in pages:
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _wait_job(mc, job_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        job = mc.get_job(Id=job_id)["Job"]
        if job["Status"] in _TERMINAL:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {job['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _submit(mc, **request) -> str:
    """CreateJob, retried while a new role is still refused as unassumable."""
    for attempt in range(10):
        try:
            return mc.create_job(**request)["Job"]["Id"]
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "ForbiddenException" or (
                    "permission to assume the IAM role" not in err.get("Message", "")):
                raise
        time.sleep(2)
    raise AssertionError("unreachable")


def _run_job(ctx, mc, budget_s: float, **request) -> dict:
    """Submit and wait for a terminal status, resubmitting while the new role's policy propagates."""
    job = {}
    for _ in range(3):
        job_id = _submit(mc, **request)
        ctx.on_cleanup(lambda j=job_id: _stop_job(mc, j))
        job = _wait_job(mc, job_id, budget_s)
        # 1401 and 1613: the role's new inline policy does not yet allow S3 or the feed calls
        if job["Status"] == "ERROR" and job.get("ErrorCode") in (1401, 1613):
            continue
        return job
    return job


def _stop_job(mc, job_id: str) -> None:
    """Cancel the job if it is still running, then wait for a terminal status."""
    if mc.get_job(Id=job_id)["Job"]["Status"] not in _TERMINAL:
        mc.cancel_job(Id=job_id)
    _wait_job(mc, job_id, 240.0)


def _feed_gone(ei, feed_id: str, budget_s: float) -> str:
    """Poll GetFeed until the feed reads as deleted; returns how it read."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = ei.get_feed(id=feed_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "ResourceNotFoundException"
            raise
        if status == "DELETED":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"managed feed still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _settings(bucket: str, scaling: str, name: str) -> dict:
    return {
        "TimecodeConfig": {"Source": "ZEROBASED"},
        "Inputs": [{
            "FileInput": f"s3://{bucket}/in/wide.mp4",
            "TimecodeSource": "ZEROBASED",
            "VideoSelector": {},
        }],
        "OutputGroups": [{
            "Name": "File Group",
            "OutputGroupSettings": {
                "Type": "FILE_GROUP_SETTINGS",
                "FileGroupSettings": {"Destination": f"s3://{bucket}/out/{name}"},
            },
            "Outputs": [{
                "ContainerSettings": {"Container": "MP4", "Mp4Settings": {}},
                "VideoDescription": {
                    "Width": _OUT_W,
                    "Height": _OUT_H,
                    "ScalingBehavior": scaling,
                    "CodecSettings": {
                        "Codec": "H_264",
                        "H264Settings": {
                            "RateControlMode": "QVBR",
                            "QvbrSettings": {"QvbrQualityLevel": 7},
                            "MaxBitrate": 1000000,
                        },
                    },
                },
            }],
        }],
    }


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A SMART_CROP job runs through exactly one MediaConvert-managed inference feed, deletes that
    feed once the job ends, and fills the vertical frame with a crop of the wide source, where an
    otherwise identical DEFAULT (fit with padding) job letterboxes the whole source.

    Reference: https://docs.aws.amazon.com/mediaconvert/latest/ug/elemental-inference.html
    Reference: https://docs.aws.amazon.com/mediaconvert/latest/ug/smart-cropping-with-elemental-inference.html
    """
    require_tools("ffmpeg", "ffprobe")  # ffprobe reads the frame size, ffmpeg decodes a frame
    ffmpeg, ffprobe = shutil.which("ffmpeg"), shutil.which("ffprobe")
    mc = ctx.client("mediaconvert")
    ei = ctx.client("elementalinference")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-xsvc-crop-").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # S3 refuses a LocationConstraint naming us-east-1
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="in/wide.mp4", Body=_striped_clip(ffmpeg),
                  ContentType="video/mp4")

    role_name = ctx.unique_name("sim2real-xsvc-crop-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "mediaconvert.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": [
            "elemental-inference:CreateFeed", "elemental-inference:AssociateFeed",
            "elemental-inference:PutMedia", "elemental-inference:GetMetadata",
            "elemental-inference:DeleteFeed", "elemental-inference:TagResource"],
         "Resource": "*"},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="smart-crop", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="smart-crop"),
        "NoSuchEntity"))

    queue = ctx.unique_name("sim2real-xsvc-crop-q-")
    mc.create_queue(Name=queue, MaximumConcurrentFeeds=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda q=queue: mc.delete_queue(Name=q), "NotFoundException"))

    # fixed-wait: a new inline role policy exposes no readiness condition to poll
    time.sleep(10)
    left = ctx.time_left()
    left = 900.0 if left is None else left
    budget = max(60.0, min(300.0, (left - 300.0) / 2))
    job = _run_job(ctx, mc, budget, Role=role_arn, Queue=queue,
                   Settings=_settings(bucket, "SMART_CROP", "tall"), Tags={"sim2real": CHECK})
    assert job["Status"] == "COMPLETE", (
        f"job ended {job['Status']!r} with code {job.get('ErrorCode')!r}: {job.get('ErrorMessage')!r}"
    )

    conf = job.get("ElementalInferenceConfiguration") or {}
    features = conf.get("Features")
    assert features == ["SMART_CROP"], f"job reported inference features {features!r}"
    feeds = conf.get("Feeds") or []
    assert len(feeds) == 1, f"a smart job reported {len(feeds)} inference feeds: {feeds!r}"
    feed_arn = feeds[0].get("Arn", "")
    m = re.fullmatch(r"arn:aws[a-z-]*:elemental-inference:([a-z0-9-]+):(\d{12}):feed/([a-z0-9]{19})",
                     feed_arn)
    assert m and m.group(1) == ctx.region and m.group(2) == ctx.account, (
        f"managed feed ARN is not a feed of this account and Region: shape {bool(m)!r}"
    )
    gone = _feed_gone(ei, m.group(3), 180.0)
    assert gone == "ResourceNotFoundException", f"managed feed after the job reads {gone!r}"

    twin = _run_job(ctx, mc, budget, Role=role_arn, Queue=queue,
                    Settings=_settings(bucket, "DEFAULT", "padded"), Tags={"sim2real": CHECK})
    assert twin["Status"] == "COMPLETE", (
        f"DEFAULT job ended {twin['Status']!r} with code {twin.get('ErrorCode')!r}"
    )
    assert not (twin.get("ElementalInferenceConfiguration") or {}).get("Feeds"), (
        "a job with no smart feature reported an inference feed"
    )

    keys = sorted(o["Key"] for p in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix="out/") for o in p.get("Contents", []))
    assert keys == ["out/padded.mp4", "out/tall.mp4"], f"output prefix holds {keys!r}"
    cropped = s3.get_object(Bucket=bucket, Key="out/tall.mp4")["Body"].read()
    padded = s3.get_object(Bucket=bucket, Key="out/padded.mp4")["Body"].read()
    for label, body in (("SMART_CROP", cropped), ("DEFAULT", padded)):
        size = _frame_size(ffprobe, body)
        assert size == (_OUT_W, _OUT_H), f"{label} frame is {size!r}, requested {(_OUT_W, _OUT_H)!r}"

    pad_top, _ = _picture(ffmpeg, padded)
    assert pad_top <= 40, f"DEFAULT output's top band has mean luma {pad_top:.0f}, expected a black bar"
    crop_top, crop_edges = _picture(ffmpeg, cropped)
    assert crop_top >= 90, f"SMART_CROP output's top band has mean luma {crop_top:.0f}, not picture"
    # the source's 32 px stripe period scaled by 640/360 leaves about 13 edges across 360 px;
    # squeezing the full 640 px width into 360 would leave about 39
    assert crop_edges <= 22, f"SMART_CROP middle row crosses {crop_edges} stripe edges"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
