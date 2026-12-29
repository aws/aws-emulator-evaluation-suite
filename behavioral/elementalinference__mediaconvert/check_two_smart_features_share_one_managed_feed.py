"""two-smart-features-share-one-managed-feed."""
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

CHECK = "two-smart-features-share-one-managed-feed"
GROUP = "smart-features"
SERVICES = ["elementalinference", "mediaconvert"]

_OUT_W, _OUT_H = 360, 640
_TERMINAL = ("COMPLETE", "ERROR", "CANCELED")
_SPOKEN = "The orange bicycle is parked beside the library. The orange bicycle is still there."


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _spoken_clip(ffmpeg: str, speech: bytes) -> bytes:
    """A 640x360 H.264 clip of vertical stripes (16 px at luma 120, 16 px at luma 220) carrying the
    synthesized speech as its AAC track."""
    with tempfile.TemporaryDirectory() as tmp:
        voice, path = os.path.join(tmp, "voice.mp3"), os.path.join(tmp, "spoken.mp4")
        with open(voice, "wb") as fh:
            fh.write(speech)
        subprocess.run(
            [ffmpeg, "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi",
             "-i", "color=c=gray:s=640x360:r=25", "-i", voice, "-shortest",
             "-vf", "geq=lum='if(lt(mod(X,32),16),120,220)':cb=128:cr=128",
             "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac", "-ar", "48000", path],
            check=True, capture_output=True, timeout=120,
        )
        with open(path, "rb") as fh:
            return fh.read()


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


def _picture(ffmpeg: str, data: bytes) -> tuple[float, int]:
    """(mean luma of the top 100 rows, stripe edges along the middle row) of the frame at 1 s.

    Padding leaves the top band black; squeezing the whole 640 px width into the frame narrows the
    stripes to about 39 edges, where a crop at the source's aspect leaves about 13.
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


def _settings(bucket: str) -> dict:
    h264 = {"Codec": "H_264", "H264Settings": {
        "RateControlMode": "QVBR", "QvbrSettings": {"QvbrQualityLevel": 7}, "MaxBitrate": 1000000}}
    return {
        "TimecodeConfig": {"Source": "ZEROBASED"},
        "Inputs": [{
            "FileInput": f"s3://{bucket}/in/spoken.mp4",
            "TimecodeSource": "ZEROBASED",
            "VideoSelector": {},
            "AudioSelectors": {"Audio Selector 1": {"DefaultSelection": "DEFAULT"}},
        }],
        "OutputGroups": [{
            "Name": "File Group",
            "OutputGroupSettings": {
                "Type": "FILE_GROUP_SETTINGS",
                "FileGroupSettings": {"Destination": f"s3://{bucket}/out/clip"},
            },
            "Outputs": [
                {
                    "NameModifier": "-tall",
                    "ContainerSettings": {"Container": "MP4", "Mp4Settings": {}},
                    "VideoDescription": {"Width": _OUT_W, "Height": _OUT_H,
                                         "ScalingBehavior": "SMART_CROP", "CodecSettings": h264},
                },
                {
                    "NameModifier": "-subs",
                    "Extension": "srt",
                    "ContainerSettings": {"Container": "RAW"},
                    "CaptionDescriptions": [{
                        "Source": "SMART_SUBTITLE",
                        "AudioSourceNames": ["Audio Selector 1"],
                        "LanguageCode": "ENG",
                        "DestinationSettings": {"DestinationType": "SRT"},
                    }],
                },
            ],
        }],
    }


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A job enabling both SMART_CROP and SMART_SUBTITLE reports one managed inference feed, which
    Elemental Inference no longer finds once the job ends, and writes a vertical video filled by a
    crop at the source's aspect plus SRT subtitles of the spoken words.

    Reference: https://docs.aws.amazon.com/mediaconvert/latest/ug/elemental-inference.html
    Reference: https://docs.aws.amazon.com/mediaconvert/latest/ug/smart-subtitling-with-elemental-inference.html
    """
    require_tools("ffmpeg", "ffprobe")
    ffmpeg, ffprobe = shutil.which("ffmpeg"), shutil.which("ffprobe")
    mc = ctx.client("mediaconvert")
    ei = ctx.client("elementalinference")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    polly = ctx.client("polly")

    bucket = ctx.unique_name("sim2real-xsvc-twofeat-").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # S3 refuses a LocationConstraint naming us-east-1
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    speech = polly.synthesize_speech(Text=_SPOKEN, OutputFormat="mp3", VoiceId="Joanna",
                                     SampleRate="22050")["AudioStream"].read()
    s3.put_object(Bucket=bucket, Key="in/spoken.mp4", Body=_spoken_clip(ffmpeg, speech),
                  ContentType="video/mp4")

    role_name = ctx.unique_name("sim2real-xsvc-twofeat-")[:64]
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
    iam.put_role_policy(RoleName=role_name, PolicyName="smart-features", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="smart-features"),
        "NoSuchEntity"))

    queue = ctx.unique_name("sim2real-xsvc-twofeat-q-")
    mc.create_queue(Name=queue, MaximumConcurrentFeeds=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda q=queue: mc.delete_queue(Name=q), "NotFoundException"))

    # fixed-wait: a new inline role policy exposes no readiness condition to poll
    time.sleep(10)
    left = ctx.time_left()
    left = 900.0 if left is None else left
    job = _run_job(ctx, mc, max(60.0, min(600.0, left - 300.0)), Role=role_arn, Queue=queue,
                   Settings=_settings(bucket), Tags={"sim2real": CHECK})
    assert job["Status"] == "COMPLETE", (
        f"job ended {job['Status']!r} with code {job.get('ErrorCode')!r}: {job.get('ErrorMessage')!r}"
    )

    conf = job.get("ElementalInferenceConfiguration") or {}
    features = conf.get("Features")
    assert sorted(features or []) == ["SMART_CROP", "SMART_SUBTITLE"], (
        f"job reported inference features {features!r}"
    )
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

    keys = sorted(o["Key"] for p in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix="out/") for o in p.get("Contents", []))
    assert keys == ["out/clip-subs.srt", "out/clip-tall.mp4"], f"output prefix holds {keys!r}"
    tall = s3.get_object(Bucket=bucket, Key="out/clip-tall.mp4")["Body"].read()
    size = _frame_size(ffprobe, tall)
    assert size == (_OUT_W, _OUT_H), f"output frame is {size!r}, requested {(_OUT_W, _OUT_H)!r}"
    top, edges = _picture(ffmpeg, tall)
    assert top >= 90, f"cropped output's top band has mean luma {top:.0f}, not picture"
    assert edges <= 22, f"cropped output's middle row crosses {edges} stripe edges"
    srt = s3.get_object(Bucket=bucket, Key="out/clip-subs.srt")["Body"].read().decode("utf-8", "replace")
    words = set(re.findall(r"[a-z]+", srt.lower()))
    assert {"orange", "bicycle", "library"} <= words, f"subtitles hold {srt[:200]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
