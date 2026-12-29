"""feed-configuration-source-without-smart-feature-rejected."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "feed-configuration-source-without-smart-feature-rejected"
GROUP = "smart-features"
SERVICES = ["elementalinference", "mediaconvert"]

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


def _clip(ffmpeg: str) -> bytes:
    """A 2 s 640x360 H.264 test pattern, the input both requests name."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "source.mp4")
        subprocess.run(
            [ffmpeg, "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi",
             "-i", "testsrc=size=640x360:rate=25:duration=2",
             "-c:v", "libx264", "-pix_fmt", "yuv420p", path],
            check=True, capture_output=True, timeout=120,
        )
        with open(path, "rb") as fh:
            return fh.read()


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _delete_feed(ei, feed_id: str) -> None:
    """Delete the source feed and poll until GetFeed no longer finds it."""
    ei.delete_feed(id=feed_id)
    deadline = time.monotonic() + 180.0
    while True:
        try:
            status = ei.get_feed(id=feed_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"source feed still {status!r} after its delete")
        time.sleep(2)


def _wait_available(ei, feed_id: str) -> dict:
    deadline = time.monotonic() + 120.0
    while True:
        feed = ei.get_feed(id=feed_id)
        if feed["status"] in ("AVAILABLE", "ACTIVE"):
            return feed
        if time.monotonic() > deadline:
            raise AssertionError(f"source feed still {feed['status']!r} after creation")
        time.sleep(2)


def _stop_job(mc, job_id: str) -> None:
    if mc.get_job(Id=job_id)["Job"]["Status"] not in _TERMINAL:
        mc.cancel_job(Id=job_id)
    deadline = time.monotonic() + 240.0
    while mc.get_job(Id=job_id)["Job"]["Status"] not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError("a job that should never have been created is still running")
        time.sleep(2)


def _refusal(ctx, mc, **kwargs) -> tuple[str, str]:
    """(code, message) CreateJob is refused with; an accepted job is stopped and fails the check."""
    try:
        job = mc.create_job(**kwargs)["Job"]
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    ctx.on_cleanup(lambda j=job["Id"]: _stop_job(mc, j))
    raise AssertionError(f"CreateJob was accepted, job status {job['Status']!r}")


def _completed_job(ctx, mc, request: dict) -> dict:
    """Submit a request CreateJob should accept and wait for its job to end.

    A new role is refused as unassumable until its trust policy reaches MediaConvert, and a job
    fails with 1401 or 1613 until its inline policy does; both are resubmitted, a bounded number
    of times.
    """
    job = {}
    for _ in range(3):
        for attempt in range(10):
            try:
                job = mc.create_job(**request)["Job"]
                break
            except ClientError as exc:
                err = exc.response["Error"]
                if attempt == 9 or err["Code"] != "ForbiddenException" or (
                        "permission to assume the IAM role" not in err.get("Message", "")):
                    raise
            time.sleep(2)
        ctx.on_cleanup(lambda j=job["Id"]: _stop_job(mc, j))
        left = ctx.time_left()
        deadline = time.monotonic() + max(60.0, min(600.0, (900.0 if left is None else left) - 300.0))
        while job["Status"] not in _TERMINAL:
            if time.monotonic() > deadline:
                raise AssertionError(f"accepted job still {job['Status']!r} at its deadline")
            time.sleep(2)
            job = mc.get_job(Id=job["Id"])["Job"]
        if job["Status"] == "ERROR" and job.get("ErrorCode") in (1401, 1613):
            continue
        return job
    return job


def _settings(bucket: str) -> dict:
    return {
        "Inputs": [{"FileInput": f"s3://{bucket}/in/source.mp4", "VideoSelector": {}}],
        "OutputGroups": [{
            "Name": "File Group",
            "OutputGroupSettings": {
                "Type": "FILE_GROUP_SETTINGS",
                "FileGroupSettings": {"Destination": f"s3://{bucket}/out/plain"},
            },
            "Outputs": [{
                "ContainerSettings": {"Container": "MP4", "Mp4Settings": {}},
                "VideoDescription": {
                    "Width": 360,
                    "Height": 640,
                    "ScalingBehavior": "FIT",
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateJob naming a live inference feed as its configuration source, with no Smart feature
    enabled in any output, is refused with BadRequestException and creates no job in the queue;
    the same request with SMART_CROP as its output's scaling behavior is accepted and completes.

    Reference: https://docs.aws.amazon.com/mediaconvert/latest/ug/elemental-inference.html
    """
    require_tools("ffmpeg")
    mc = ctx.client("mediaconvert")
    ei = ctx.client("elementalinference")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-xsvc-srcfeed-").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # S3 refuses a LocationConstraint naming us-east-1
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="in/source.mp4", Body=_clip(shutil.which("ffmpeg")),
                  ContentType="video/mp4")

    role_name = ctx.unique_name("sim2real-xsvc-srcfeed-")[:64]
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
            "elemental-inference:DeleteFeed", "elemental-inference:TagResource",
            "elemental-inference:GetFeed"],
         "Resource": "*"},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="inference", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="inference"),
        "NoSuchEntity"))

    queue = ctx.unique_name("sim2real-xsvc-srcfeed-q-")
    mc.create_queue(Name=queue, MaximumConcurrentFeeds=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda q=queue: mc.delete_queue(Name=q), "NotFoundException"))

    feed_name = ctx.unique_name("sim2real-xsvc-src-")[:128]
    feed = ei.create_feed(
        name=feed_name,
        outputs=[{"name": "crop", "outputConfig": {"cropping": {}}, "status": "ENABLED"}],
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda f=feed["id"]: _delete_feed(ei, f), "ResourceNotFoundException"))
    live = _wait_available(ei, feed["id"])
    assert live["arn"] == feed["arn"], "GetFeed returned a different ARN than CreateFeed"

    request = {
        "Role": role_arn, "Queue": queue, "Settings": _settings(bucket),
        "ElementalInferenceSettings": {"FeedConfigurationSource": {"FeedArn": feed["arn"]}},
        "Tags": {"sim2real": CHECK},
    }
    for _ in range(10):
        got = _refusal(ctx, mc, **request)
        # a new role is refused as unassumable until its trust policy reaches MediaConvert
        if got[0] == "ForbiddenException" and "permission to assume the IAM role" in got[1]:
            time.sleep(2)
            continue
        break
    expected = (
        "BadRequestException",
        "You submitted a job that references an AWS Elemental Inference Feed configuration source"
        " ARN, but doesnt include any AWS Elemental Inference smart features. To resolve: Enable"
        " one or more smart features in your job. Then resubmit your job.",
    )
    assert got == expected, f"CreateJob refusal was {got!r}, expected {expected!r}"

    listed = [j for p in mc.get_paginator("list_jobs").paginate(Queue=queue) for j in p["Jobs"]]
    assert listed == [], f"the refused request left {len(listed)} job(s) in its queue"

    video = request["Settings"]["OutputGroups"][0]["Outputs"][0]["VideoDescription"]
    video["ScalingBehavior"] = "SMART_CROP"
    job = _completed_job(ctx, mc, request)
    assert job["Status"] == "COMPLETE", (
        f"smart job ended {job['Status']!r} with code {job.get('ErrorCode')!r}"
    )
    features = (job.get("ElementalInferenceConfiguration") or {}).get("Features")
    assert features == ["SMART_CROP"], f"accepted job reported inference features {features!r}"
    keys = [o["Key"] for p in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="out/")
            for o in p.get("Contents", [])]
    assert keys == ["out/plain.mp4"], f"output prefix holds {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
