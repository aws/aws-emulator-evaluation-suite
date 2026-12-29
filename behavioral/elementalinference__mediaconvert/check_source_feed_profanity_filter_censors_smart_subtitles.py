"""source-feed-profanity-filter-censors-smart-subtitles."""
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

CHECK = "source-feed-profanity-filter-censors-smart-subtitles"
GROUP = "smart-features"
SERVICES = ["elementalinference", "mediaconvert"]

_OUT_W, _OUT_H = 360, 640
_TERMINAL = ("COMPLETE", "ERROR", "CANCELED")
_SPOKEN = "The orange bicycle is parked beside the library. Oh shit, the bicycle is gone."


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
    """A 640x360 H.264 test pattern carrying the synthesized speech as its AAC track."""
    with tempfile.TemporaryDirectory() as tmp:
        voice, path = os.path.join(tmp, "voice.mp3"), os.path.join(tmp, "spoken.mp4")
        with open(voice, "wb") as fh:
            fh.write(speech)
        subprocess.run(
            [ffmpeg, "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi",
             "-i", "testsrc2=size=640x360:rate=25", "-i", voice, "-shortest",
             "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac", "-ar", "48000", path],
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


def _drop_source_feed(ei, feed_id: str) -> None:
    """Delete the source feed, then poll until GetFeed no longer finds it."""
    ei.delete_feed(id=feed_id)
    _feed_gone(ei, feed_id, 180.0)


def _settings(bucket: str, dest: str) -> dict:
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
                "FileGroupSettings": {"Destination": f"s3://{bucket}/{dest}"},
            },
            "Outputs": [
                {
                    "NameModifier": "-video",
                    "ContainerSettings": {"Container": "MP4", "Mp4Settings": {}},
                    "VideoDescription": {"CodecSettings": {"Codec": "H_264", "H264Settings": {
                        "RateControlMode": "QVBR", "QvbrSettings": {"QvbrQualityLevel": 7},
                        "MaxBitrate": 1000000}}},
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


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A SMART_SUBTITLE job naming a source feed with the CENSOR profanity filter masks a spoken
    profanity its unconfigured twin transcribes, through a managed feed other than the source.

    Reference: https://docs.aws.amazon.com/mediaconvert/latest/ug/elemental-inference.html
    Reference: https://docs.aws.amazon.com/mediaconvert/latest/ug/smart-subtitling-with-elemental-inference.html
    """
    require_tools("ffmpeg")
    ffmpeg = shutil.which("ffmpeg")
    mc = ctx.client("mediaconvert")
    ei = ctx.client("elementalinference")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    polly = ctx.client("polly")

    bucket = ctx.unique_name("sim2real-xsvc-censor-").lower()[:63]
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

    role_name = ctx.unique_name("sim2real-xsvc-censor-")[:64]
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
    iam.put_role_policy(RoleName=role_name, PolicyName="subtitles", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="subtitles"),
        "NoSuchEntity"))

    queue = ctx.unique_name("sim2real-xsvc-censor-q-")
    mc.create_queue(Name=queue, MaximumConcurrentFeeds=2, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda q=queue: mc.delete_queue(Name=q), "NotFoundException"))

    source = ei.create_feed(
        name=ctx.unique_name("sim2real-xsvc-censor-src-")[:128],
        outputs=[{"name": "subtitles", "status": "ENABLED", "outputConfig": {
            "subtitling": {"language": "eng", "profanityFilter": "CENSOR"}}}],
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda f=source["id"]: _drop_source_feed(ei, f),
                             "ResourceNotFoundException"))

    # fixed-wait: a new inline role policy exposes no readiness condition to poll
    time.sleep(10)
    left = ctx.time_left()
    left = 900.0 if left is None else left
    source_setting = {"FeedConfigurationSource": {"FeedArn": source["arn"]}}
    done = {}
    for label, extra in (("plain", {}), ("censored", {"ElementalInferenceSettings": source_setting})):
        done[label] = _run_job(ctx, mc, max(60.0, min(600.0, left - 300.0)), Role=role_arn,
                               Queue=queue, Settings=_settings(bucket, f"{label}/clip"),
                               Tags={"sim2real": CHECK}, **extra)
    for label, job in done.items():
        assert job["Status"] == "COMPLETE", (
            f"{label} job ended {job['Status']!r} with code {job.get('ErrorCode')!r}: "
            f"{job.get('ErrorMessage')!r}"
        )

    job = done["censored"]
    echoed = (job.get("ElementalInferenceSettings") or {}).get("FeedConfigurationSource", {})
    assert echoed.get("FeedArn") == source["arn"], "job does not carry its configuration source"
    feeds = (job.get("ElementalInferenceConfiguration") or {}).get("Feeds") or []
    assert len(feeds) == 1, f"the job reported {len(feeds)} inference feeds"
    assert feeds[0].get("Arn") != source["arn"], "the job ran on its source feed, not a managed one"
    gone = _feed_gone(ei, feeds[0]["Arn"].rsplit("/", 1)[-1], 180.0)
    assert gone == "ResourceNotFoundException", f"managed feed after the job reads {gone!r}"
    kept = ei.get_feed(id=source["id"])
    assert kept["status"] in ("AVAILABLE", "ACTIVE"), f"source feed reads {kept['status']!r}"

    texts = {}
    for label in done:
        body = s3.get_object(Bucket=bucket, Key=f"{label}/clip-subs.srt")["Body"].read()
        texts[label] = body.decode("utf-8", "replace")
        words = set(re.findall(r"[a-z]+", texts[label].lower()))
        assert {"orange", "bicycle", "library"} <= words, f"{label} subtitles: {texts[label][:300]!r}"
    plain_words = set(re.findall(r"[a-z*]+", texts["plain"].lower()))
    censored_words = set(re.findall(r"[a-z*]+", texts["censored"].lower()))
    assert "shit" in plain_words, f"unfiltered subtitles: {texts['plain'][:300]!r}"
    assert "shit" not in censored_words and "****" in censored_words, (
        f"subtitles under the CENSOR source feed: {texts['censored'][:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
