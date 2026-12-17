"""channel-start-stop-lifecycle."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "channel-start-stop-lifecycle"
GROUP = "state"
SERVICES = ["medialive"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """StartChannel/StopChannel drive a real IDLE->STARTING->RUNNING->STOPPING->IDLE cycle; the
    channel pulls an HLS input the check renders and stores in its own bucket."""
    require_tools("ffmpeg")
    medialive = ctx.client("medialive")
    role_arn = _iam_role_for_medialive(ctx)
    bucket = _s3_bucket_for_medialive(ctx)
    input_obj = _create_pull_input(ctx, ctx.unique_name("sim2real-medialive-input-"), _stage_hls_source(ctx, bucket))
    channel = _create_minimal_channel(
        ctx, ctx.unique_name("sim2real-medialive-chan-"), input_obj["Id"], role_arn, bucket
    )
    channel_id = channel["Id"]
    idle_state = _wait_for_channel_state(ctx, channel_id, {"IDLE", "CREATE_FAILED"}, timeout_s=180.0)
    assert idle_state == "IDLE", f"channel settled into {idle_state} instead of IDLE"

    medialive.start_channel(ChannelId=channel_id)
    running_state = _wait_for_channel_state(ctx, channel_id, {"RUNNING", "CREATE_FAILED"}, timeout_s=600.0)
    assert running_state == "RUNNING", f"channel entered {running_state} instead of RUNNING"
    described = medialive.describe_channel(ChannelId=channel_id)
    assert described["PipelinesRunningCount"] >= 1, (
        f"expected >=1 running pipeline after StartChannel, got {described['PipelinesRunningCount']}"
    )

    medialive.stop_channel(ChannelId=channel_id)
    idle_state = _wait_for_channel_state(ctx, channel_id, {"IDLE"}, timeout_s=600.0)
    assert idle_state == "IDLE", f"channel settled into {idle_state} instead of IDLE after StopChannel"
    described_after_stop = medialive.describe_channel(ChannelId=channel_id)
    assert described_after_stop["PipelinesRunningCount"] == 0, (
        f"expected 0 running pipelines after StopChannel, got {described_after_stop['PipelinesRunningCount']}"
    )


# ===== helpers =====
def _iam_role_for_medialive(ctx):
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-medialive-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "medialive.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real-env", "Value": "test"}, {"Key": "sim2real-owner", "Value": "behavioral"}],
    )
    role_arn = role["Role"]["Arn"]
    policy_arn = "arn:aws:iam::aws:policy/AmazonS3FullAccess"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
    ctx.on_cleanup(lambda: _teardown(lambda: iam.delete_role(RoleName=role_name)))
    ctx.on_cleanup(lambda: _teardown(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=policy_arn)))
    return role_arn


def _s3_bucket_for_medialive(ctx):
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-medialive-").lower().replace("_", "-")[:63].strip("-")
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region CreateBucket rejects an explicit LocationConstraint for;
    # every other region requires one. Not a resource pin — a fixed S3 API quirk.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(
        Bucket=bucket,
        Tagging={"TagSet": [{"Key": "sim2real-env", "Value": "test"}, {"Key": "sim2real-owner", "Value": "behavioral"}]},
    )

    def _cleanup_bucket():
        while objs := s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            for o in objs:
                s3.delete_object(Bucket=bucket, Key=o["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(lambda: _teardown(_cleanup_bucket))
    return bucket


_HLS_KEY = "hls/index.m3u8"


def _encode_hls(workdir):
    """A 60-second H.264/AAC HLS VOD rendition of ffmpeg's test pattern: {file name: bytes}."""
    proc = subprocess.run(
        ["ffmpeg", "-hide_banner", "-loglevel", "error", "-nostdin", "-y",
         "-f", "lavfi", "-i", "testsrc2=size=640x360:rate=30:duration=60",
         "-f", "lavfi", "-i", "sine=frequency=1000:sample_rate=48000:duration=60",
         "-c:v", "libx264", "-pix_fmt", "yuv420p", "-profile:v", "main", "-g", "60",
         "-b:v", "800k", "-c:a", "aac", "-b:a", "128k", "-ar", "48000", "-ac", "2",
         "-f", "hls", "-hls_time", "6", "-hls_playlist_type", "vod",
         "-hls_segment_filename", os.path.join(workdir, "seg%03d.ts"),
         os.path.join(workdir, "index.m3u8")],
        capture_output=True, text=True, timeout=180,
    )
    assert proc.returncode == 0, f"ffmpeg exited {proc.returncode}: {proc.stderr[-400:]!r}"
    names = sorted(os.listdir(workdir))
    assert "index.m3u8" in names and any(n.endswith(".ts") for n in names), (
        f"ffmpeg wrote no HLS playlist and segments: {names!r}")
    out = {}
    for n in names:
        with open(os.path.join(workdir, n), "rb") as fh:
            out[n] = fh.read()
    return out


def _stage_hls_source(ctx, bucket):
    """The channel's HLS input, written into the check's own (private) bucket; returns the
    s3ssl:// URL MediaLive pulls it from with the channel role."""
    s3 = ctx.client("s3")
    prefix = _HLS_KEY.rsplit("/", 1)[0]
    with tempfile.TemporaryDirectory() as workdir:
        files = _encode_hls(workdir)
    for n, body in files.items():
        kind = "application/vnd.apple.mpegurl" if n.endswith(".m3u8") else "video/mp2t"
        s3.put_object(Bucket=bucket, Key=f"{prefix}/{n}", Body=body, ContentType=kind)
    return f"s3ssl://{bucket}/{_HLS_KEY}"


def _create_pull_input(ctx, name, source_url):
    medialive = ctx.client("medialive")
    resp = medialive.create_input(
        Name=name,
        Type="URL_PULL",
        Sources=[{"Url": source_url}],
        Tags={"sim2real-env": "test", "sim2real-owner": "behavioral"},
    )["Input"]
    ctx.on_cleanup(lambda: _teardown(lambda: _input_gone_step(medialive, resp["Id"])))
    return resp


def _minimal_encoder_settings():
    return {
        "AudioDescriptions": [
            {
                "Name": "audio_1",
                "AudioSelectorName": "default",
                "CodecSettings": {
                    "AacSettings": {"Bitrate": 192000.0, "CodingMode": "CODING_MODE_2_0", "SampleRate": 48000.0}
                },
            }
        ],
        "VideoDescriptions": [
            {
                "Name": "video_1",
                "Width": 640,
                "Height": 360,
                "CodecSettings": {
                    "H264Settings": {
                        "Bitrate": 1000000,
                        "RateControlMode": "CBR",
                        "FramerateControl": "SPECIFIED",
                        "FramerateNumerator": 30,
                        "FramerateDenominator": 1,
                        "GopSize": 90,
                        "GopSizeUnits": "FRAMES",
                        "ParControl": "SPECIFIED",
                        "ParNumerator": 1,
                        "ParDenominator": 1,
                    }
                },
            }
        ],
        "OutputGroups": [
            {
                "Name": "group1",
                "OutputGroupSettings": {"ArchiveGroupSettings": {"Destination": {"DestinationRefId": "destination1"}}},
                "Outputs": [
                    {
                        "OutputName": "output1",
                        "VideoDescriptionName": "video_1",
                        "AudioDescriptionNames": ["audio_1"],
                        "OutputSettings": {"ArchiveOutputSettings": {"ContainerSettings": {"M2tsSettings": {}}}},
                    }
                ],
            }
        ],
        "TimecodeConfig": {"Source": "EMBEDDED"},
    }


def _create_channel_with_retry(medialive, kwargs, timeout_s=60.0, interval_s=5.0):
    """CreateChannel, retrying a role-not-yet-assumable rejection.

    IAM role/policy propagation is not instant, and MediaLive validates the role at
    channel-creation time, so a just-attached policy can be rejected for the first few
    seconds. Retrying only that specific rejection is the wait; any other error raises
    immediately.
    """
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last_err = None
    while True:
        try:
            return medialive.create_channel(**kwargs)
        except ClientError as exc:
            message = exc.response.get("Error", {}).get("Message", "")
            if "role" not in message.lower():
                raise
            last_err = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"CreateChannel never accepted the execution role within {timeout_s}s: {last_err}"
                ) from last_err
            time.sleep(interval_s)


def _create_minimal_channel(ctx, name, input_id, role_arn, bucket):
    medialive = ctx.client("medialive")
    resp = _create_channel_with_retry(
        medialive,
        {
            "Name": name,
            "ChannelClass": "SINGLE_PIPELINE",
            "RoleArn": role_arn,
            "InputAttachments": [{"InputAttachmentName": "input1", "InputId": input_id}],
            "InputSpecification": {"Codec": "AVC", "MaximumBitrate": "MAX_10_MBPS", "Resolution": "SD"},
            "Destinations": [{"Id": "destination1", "Settings": [{"Url": f"s3://{bucket}/mlout"}]}],
            "EncoderSettings": _minimal_encoder_settings(),
            "Tags": {"sim2real-env": "test", "sim2real-owner": "behavioral"},
        },
    )["Channel"]
    ctx.on_cleanup(lambda: _teardown(lambda: _channel_gone_step(medialive, resp["Id"]), 300.0))
    return resp


def _wait_for_channel_state(ctx, channel_id, target_states, timeout_s=600.0, interval_s=10.0):
    medialive = ctx.client("medialive")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = medialive.describe_channel(ChannelId=channel_id)["State"]
        if last in target_states:
            return last
        time.sleep(interval_s)
    raise AssertionError(f"channel {channel_id} never reached {target_states}, last state={last}")


_GONE = ("NotFoundException", "NoSuchEntity", "NoSuchBucket")


def _teardown(step, timeout_s=120.0):
    """Teardown: call step() every 2 s until it returns anything but False. A not-found code
    means gone, ConflictException (still busy) retries to the deadline, anything else raises."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            if step() is not False:
                return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in _GONE:
                return
            if code != "ConflictException" or time.monotonic() >= deadline:
                raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"teardown did not finish within {timeout_s}s")
        time.sleep(2)


def _channel_gone_step(medialive, channel_id):
    """One teardown step: stop a running channel, delete an idle one; done once DELETED."""
    state = medialive.describe_channel(ChannelId=channel_id)["State"]
    if state == "DELETED":
        return True
    if state == "RUNNING":
        medialive.stop_channel(ChannelId=channel_id)
    elif state in ("IDLE", "CREATE_FAILED", "UPDATE_FAILED"):
        medialive.delete_channel(ChannelId=channel_id)
    return False


def _input_gone_step(medialive, input_id):
    """One teardown step: delete a detached input; done once DELETED."""
    state = medialive.describe_input(InputId=input_id)["State"]
    if state == "DELETED":
        return True
    if state == "DETACHED":
        medialive.delete_input(InputId=input_id)
    return False


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
