"""smart-job-on-zero-feed-queue-rejected."""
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

CHECK = "smart-job-on-zero-feed-queue-rejected"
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


def _landscape_clip(ffmpeg: str) -> bytes:
    """A 3 s 640x360 H.264 test pattern rendered locally."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "wide.mp4")
        subprocess.run(
            [ffmpeg, "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi",
             "-i", "testsrc2=size=640x360:rate=25:duration=3",
             "-c:v", "libx264", "-pix_fmt", "yuv420p", path],
            check=True, capture_output=True, timeout=120,
        )
        with open(path, "rb") as fh:
            return fh.read()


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


def _refusal(ctx, mc, request: dict) -> tuple[str, str]:
    """(code, message) CreateJob is refused with; an accepted job is stopped and fails the check."""
    try:
        job = mc.create_job(**request)["Job"]
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    ctx.on_cleanup(lambda j=job["Id"]: _stop_job(mc, j))
    raise AssertionError(f"CreateJob was accepted, job status {job['Status']!r}")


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


def _keys(s3, bucket: str, prefix: str) -> list:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(o["Key"] for p in pages for o in p.get("Contents", []))


def _settings(bucket: str, dest: str) -> dict:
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
                "FileGroupSettings": {"Destination": f"s3://{bucket}/{dest}"},
            },
            "Outputs": [{
                "ContainerSettings": {"Container": "MP4", "Mp4Settings": {}},
                "VideoDescription": {
                    "Width": _OUT_W,
                    "Height": _OUT_H,
                    "ScalingBehavior": "SMART_CROP",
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


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A SMART_CROP job on a queue allowing zero inference feeds is refused with BadRequestException
    and leaves no job; once the queue allows one feed the identical request runs to completion.

    Reference: https://docs.aws.amazon.com/mediaconvert/latest/ug/elemental-inference.html
    """
    require_tools("ffmpeg")
    ffmpeg = shutil.which("ffmpeg")
    mc = ctx.client("mediaconvert")
    ei = ctx.client("elementalinference")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-xsvc-feedcap-").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # S3 refuses a LocationConstraint naming us-east-1
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="in/wide.mp4", Body=_landscape_clip(ffmpeg),
                  ContentType="video/mp4")

    role_name = ctx.unique_name("sim2real-xsvc-feedcap-")[:64]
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

    queue = ctx.unique_name("sim2real-xsvc-feedcap-q-")
    mc.create_queue(Name=queue, MaximumConcurrentFeeds=0, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda q=queue: mc.delete_queue(Name=q), "NotFoundException"))
    request = {"Role": role_arn, "Queue": queue, "Settings": _settings(bucket, "out/tall"),
               "Tags": {"sim2real": CHECK}}

    # fixed-wait: a new inline role policy exposes no readiness condition to poll
    time.sleep(10)
    got = None
    for _ in range(10):
        got = _refusal(ctx, mc, request)
        # a new role is refused as unassumable until its trust policy reaches MediaConvert
        if got[0] == "ForbiddenException" and "permission to assume the IAM role" in got[1]:
            time.sleep(2)
            continue
        break
    expected = (
        "BadRequestException",
        f"The queue '{queue}' does not have any concurrent feeds configured. To resolve: Set"
        " maximumConcurrentFeeds on the queue to a value greater than 0. Then resubmit your job.",
    )
    assert got == expected, f"CreateJob refusal was {got!r}, expected {expected!r}"
    listed = [j for p in mc.get_paginator("list_jobs").paginate(Queue=queue) for j in p["Jobs"]]
    assert listed == [], f"the refused request left {len(listed)} job(s) in its queue"

    mc.update_queue(Name=queue, MaximumConcurrentFeeds=1)
    allowed = mc.get_queue(Name=queue)["Queue"].get("MaximumConcurrentFeeds")
    assert allowed == 1, f"queue reads MaximumConcurrentFeeds {allowed!r} after the update"
    left = ctx.time_left()
    left = 900.0 if left is None else left
    job = _run_job(ctx, mc, max(60.0, min(600.0, left - 300.0)), **request)
    assert job["Status"] == "COMPLETE", (
        f"the identical job ended {job['Status']!r} with code {job.get('ErrorCode')!r}: "
        f"{job.get('ErrorMessage')!r}"
    )
    feeds = (job.get("ElementalInferenceConfiguration") or {}).get("Feeds") or []
    assert len(feeds) == 1, f"the accepted job reported {len(feeds)} inference feeds"
    feed_id = feeds[0].get("Arn", "").rsplit("/", 1)[-1]
    assert re.fullmatch(r"[a-z0-9]{19}", feed_id), "managed feed ARN does not end in a feed id"
    gone = _feed_gone(ei, feed_id, 180.0)
    assert gone == "ResourceNotFoundException", f"managed feed after the job reads {gone!r}"
    assert _keys(s3, bucket, "out/") == ["out/tall.mp4"], "the accepted job wrote no output"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
