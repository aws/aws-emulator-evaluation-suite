"""mediapackage-output-group-cmaf-ingest-serves-fmp4-ladder."""

from __future__ import annotations

import json
import os
import re
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mediapackage-output-group-cmaf-ingest-serves-fmp4-ladder"
GROUP = "cross-service"
SERVICES = ["medialive", "mediapackagev2"]

_URI_ATTR = re.compile(r'URI="([^"]+)"')


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A MediaPackage output group naming a v2 channel by group and name ingests over CMAF: the
    channel's CMAF endpoint serves an HLS ladder whose video and separate audio renditions each
    serve an ftyp init segment and moof/mdat media.

    Reference: https://docs.aws.amazon.com/medialive/latest/ug/delivering-to-mediapackage.html
    """
    from fidelity_tests_runner import require_tools

    require_tools("ffmpeg")
    mp = ctx.client("mediapackagev2")
    ml = ctx.client("medialive")

    group = ctx.unique_name()
    mp.create_channel_group(ChannelGroupName=group, Tags={"check": CHECK})
    ctx.on_cleanup(_teardown(lambda: mp.delete_channel_group(ChannelGroupName=group),
                             "ResourceNotFoundException"))
    channel = ctx.unique_name()
    made = mp.create_channel(ChannelGroupName=group, ChannelName=channel, InputType="CMAF",
                             Tags={"check": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: mp.delete_channel(ChannelGroupName=group, ChannelName=channel),
        "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:mediapackagev2:{re.escape(ctx.region)}:{ctx.account}:"
        rf"channelGroup/{re.escape(group)}/channel/{re.escape(channel)}", made["Arn"]), (
        "CreateChannel returned an ARN not of the channelGroup/<group>/channel/<name> form"
    )
    endpoint = ctx.unique_name()
    origin = mp.create_origin_endpoint(
        ChannelGroupName=group, ChannelName=channel, OriginEndpointName=endpoint,
        ContainerType="CMAF", Segment={"SegmentDurationSeconds": 4},
        HlsManifests=[{"ManifestName": "ladder", "ManifestWindowSeconds": 60}],
        Tags={"check": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: mp.delete_origin_endpoint(ChannelGroupName=group, ChannelName=channel,
                                          OriginEndpointName=endpoint),
        "ResourceNotFoundException"))
    published = [m["Url"] for m in origin.get("HlsManifests", [])]
    assert len(published) == 1, f"origin endpoint returned {len(published)} HLS manifests, not 1"
    where = urllib.parse.urlsplit(published[0])
    assert where.scheme == "https" and where.path.split("/")[-4:] == [
        group, channel, endpoint, "ladder.m3u8"], (
        "the manifest URL does not end in <group>/<channel>/<endpoint>/ladder.m3u8"
    )

    bucket = _clip_bucket(ctx)
    role_arn = _encoder_role(ctx, bucket, made["Arn"])
    input_id = _clip_input(ctx, ml, bucket)
    channel_id = _encoder(ctx, ml, role_arn, input_id, group, channel)

    assert _settle(ml, channel_id, {"IDLE", "CREATE_FAILED"}, 240.0) == "IDLE", (
        f"channel {channel_id} did not settle IDLE after create"
    )
    ml.start_channel(ChannelId=channel_id)
    state = _settle(ml, channel_id, {"RUNNING", "IDLE", "CREATE_FAILED"}, 420.0)
    assert state == "RUNNING", f"channel did not reach RUNNING after StartChannel, got {state!r}"

    deadline = _deadline(ctx, 300.0)
    top_url, top = _await_ladder(ctx, published[0], deadline)
    audio = _URI_ATTR.findall("\n".join(
        ln for ln in top.splitlines() if ln.startswith("#EXT-X-MEDIA:") and "TYPE=AUDIO" in ln))
    assert len(audio) == 1, f"the ladder declares {len(audio)} audio renditions with a URI, not 1"
    variants = _media_lines(top.encode())
    assert len(variants) == 1, f"the ladder lists {len(variants)} video variants, not 1"
    assert "RESOLUTION=448x256" in top, "the ladder's variant does not carry the encoded size"

    for kind, ref in (("video", variants[0]), ("audio", audio[0])):
        _assert_fmp4_rendition(ctx, kind, urllib.parse.urljoin(top_url, ref), deadline)


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    return time.monotonic() + cap


def _poll(ctx, url: str, ready, deadline: float, what: str) -> bytes:
    """GET ``url`` until ``ready(body)`` holds on a 200, or fail at the deadline."""
    seen = None
    while True:
        status, body = _signed_get(ctx, url)
        seen = (status, body[:160])
        if status == 200 and ready(body):
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was never served; last {seen!r}")
        time.sleep(2)


def _assert_fmp4_rendition(ctx, kind: str, playlist_url: str, deadline: float) -> None:
    """The rendition's playlist names one ftyp init segment and serves moof/mdat media."""
    playlist = _poll(ctx, playlist_url, lambda b: b"#EXTINF" in b and bool(_media_lines(b)),
                     deadline, f"the {kind} playlist")
    maps = _URI_ATTR.findall("\n".join(
        ln for ln in playlist.decode().splitlines() if ln.startswith("#EXT-X-MAP:")))
    assert len(maps) == 1, f"the {kind} playlist names {len(maps)} init segments, not 1"
    init = _poll(ctx, urllib.parse.urljoin(playlist_url, maps[0]), lambda b: len(b) >= 8,
                 deadline, f"the {kind} init segment")
    assert init[4:8] == b"ftyp", f"the {kind} init segment opens with box {init[4:8]!r}, not ftyp"
    media = _poll(ctx, urllib.parse.urljoin(playlist_url, _media_lines(playlist)[0]),
                  lambda b: len(b) >= 8, deadline, f"the {kind} media segment")
    boxes = _top_boxes(media)
    assert "moof" in boxes and "mdat" in boxes, (
        f"the {kind} media segment has top-level boxes {boxes!r}, not moof and mdat"
    )


def _top_boxes(data: bytes) -> list:
    """Names of the top-level ISO BMFF boxes in ``data``."""
    names, at = [], 0
    while at + 8 <= len(data) and len(names) < 32:
        size = int.from_bytes(data[at:at + 4], "big")
        names.append(data[at + 4:at + 8].decode("latin-1"))
        if size < 8:
            break
        at += size
    return names


def _clip_bucket(ctx) -> str:
    """A private bucket with one test clip rendered on the runner."""
    s3 = ctx.client("s3")
    name = ctx.unique_name()
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "check", "Value": CHECK}]})
    with tempfile.TemporaryDirectory() as work:
        path = os.path.join(work, "rings.mp4")
        cmd = ["ffmpeg", "-nostdin", "-y",
               "-f", "lavfi", "-i", "mandelbrot=size=448x256:rate=30",
               "-f", "lavfi", "-i", "sine=frequency=330:sample_rate=48000",
               "-t", "10", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-g", "60",
               "-b:v", "450k", "-c:a", "aac", "-b:a", "80k", "-movflags", "+faststart", path]
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        assert done.returncode == 0, f"ffmpeg could not render the clip: {done.stderr[-600:]}"
        with open(path, "rb") as fh:
            s3.put_object(Bucket=name, Key="rings.mp4", Body=fh.read(), ContentType="video/mp4")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=name, Key="rings.mp4"),
                             "NoSuchKey"))
    return name


def _encoder_role(ctx, bucket: str, packager_arn: str) -> str:
    """A role MediaLive assumes to read the clip and ingest CMAF into the v2 channel."""
    iam = ctx.client("iam")
    name = ctx.unique_name()
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "medialive.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "check", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["mediapackagev2:PutObject", "mediapackagev2:GetChannel"],
         "Resource": packager_arn},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="cmaf-ingest", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="cmaf-ingest"),
        "NoSuchEntity"))
    return arn


def _clip_input(ctx, ml, bucket: str) -> str:
    made = ml.create_input(
        Name=ctx.unique_name(), Type="MP4_FILE",
        Sources=[{"Url": f"s3://{bucket}/rings.mp4"}], Tags={"check": CHECK},
    )["Input"]
    assert re.fullmatch(r"\d+", made["Id"]), "CreateInput returned a non-numeric input Id"
    ctx.on_cleanup(_teardown(lambda i=made["Id"]: _retire_input(ml, i), "NotFoundException"))
    return made["Id"]


def _retire_input(ml, input_id: str) -> None:
    """Delete the input when no channel holds it, then wait for DELETED."""
    deadline = time.monotonic() + 240.0
    requested = False
    while True:
        state = ml.describe_input(InputId=input_id)["State"]
        if state == "DELETED":
            return
        if state == "DETACHED" and not requested:
            ml.delete_input(InputId=input_id)
            requested = True
        if time.monotonic() > deadline:
            raise AssertionError(f"input {input_id} still {state!r} at the end of its teardown")
        time.sleep(2)


def _encoder(ctx, ml, role_arn: str, input_id: str, group: str, channel: str) -> str:
    settings = {
        "TimecodeConfig": {"Source": "SYSTEMCLOCK"},
        "AudioDescriptions": [{
            "Name": "stereo", "AudioSelectorName": "default",
            "CodecSettings": {"AacSettings": {"Bitrate": 80000.0, "SampleRate": 48000.0,
                                               "CodingMode": "CODING_MODE_2_0"}}}],
        "VideoDescriptions": [{
            "Name": "rings", "Width": 448, "Height": 256,
            "CodecSettings": {"H264Settings": {
                "RateControlMode": "CBR", "Bitrate": 600000,
                "FramerateControl": "SPECIFIED", "FramerateNumerator": 30,
                "FramerateDenominator": 1, "GopSize": 2.0, "GopSizeUnits": "SECONDS",
                "ParControl": "SPECIFIED", "ParNumerator": 1, "ParDenominator": 1}}}],
        "OutputGroups": [{
            "Name": "v2-packager",
            "OutputGroupSettings": {"MediaPackageGroupSettings": {
                "Destination": {"DestinationRefId": "v2"},
                "MediapackageV2GroupSettings": {"SegmentLength": 2,
                                                "SegmentLengthUnits": "SECONDS"}}},
            "Outputs": [
                {"OutputName": "rings", "VideoDescriptionName": "rings",
                 "OutputSettings": {"MediaPackageOutputSettings": {}}},
                {"OutputName": "stereo", "AudioDescriptionNames": ["stereo"],
                 "OutputSettings": {"MediaPackageOutputSettings": {}}},
            ]}],
    }
    request = {
        "Name": ctx.unique_name(),
        "ChannelClass": "SINGLE_PIPELINE",
        "RoleArn": role_arn,
        "InputAttachments": [{"InputAttachmentName": "rings", "InputId": input_id,
                              "InputSettings": {"SourceEndBehavior": "LOOP"}}],
        "InputSpecification": {"Codec": "AVC", "Resolution": "SD",
                               "MaximumBitrate": "MAX_10_MBPS"},
        "Destinations": [{"Id": "v2", "MediaPackageSettings": [
            {"ChannelGroup": group, "ChannelName": channel}]}],
        "EncoderSettings": settings,
        "Tags": {"check": CHECK},
    }
    made = None
    for attempt in range(8):
        try:
            made = ml.create_channel(**request)["Channel"]
            break
        except ClientError as exc:
            # A just-created role can be refused as not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "UnprocessableEntityException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda c=made["Id"]: _retire_channel(ml, c), "NotFoundException"))
    assert re.fullmatch(r"\d+", made["Id"]), "CreateChannel returned a non-numeric channel Id"
    return made["Id"]


def _retire_channel(ml, channel_id: str) -> None:
    """Stop the channel if it runs, delete it once idle, and wait for DELETED."""
    deadline = time.monotonic() + 420.0
    stopped = deleted = False
    while True:
        state = ml.describe_channel(ChannelId=channel_id)["State"]
        if state == "DELETED":
            return
        if state == "RUNNING" and not stopped:
            ml.stop_channel(ChannelId=channel_id)
            stopped = True
        elif state in ("IDLE", "CREATE_FAILED") and not deleted:
            ml.delete_channel(ChannelId=channel_id)
            deleted = True
        if time.monotonic() > deadline:
            raise AssertionError(f"channel {channel_id} still {state!r} at the end of its teardown")
        time.sleep(2)


def _settle(ml, channel_id: str, terminal: set, cap_s: float) -> str:
    deadline = time.monotonic() + cap_s
    while True:
        state = ml.describe_channel(ChannelId=channel_id)["State"]
        if state in terminal or time.monotonic() > deadline:
            return state
        time.sleep(2)


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_get(ctx, url: str) -> tuple:
    """GET ``url`` signed for mediapackagev2 with the caller's own credentials."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    prepared = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "mediapackagev2", ctx.region).add_auth(prepared)
    req = urllib.request.Request(url, method="GET", headers=dict(prepared.headers))
    try:
        with urllib.request.urlopen(req, timeout=15, context=_tls(ctx)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _media_lines(playlist: bytes) -> list:
    return [ln.strip() for ln in playlist.decode("utf-8", "replace").splitlines()
            if ln.strip() and not ln.startswith("#")]


def _await_ladder(ctx, published: str, deadline: float) -> tuple:
    """Poll the multivariant playlist until it lists a variant; return its URL and text."""
    url = ctx.endpoint_url(published)
    body = _poll(ctx, url, lambda b: b.startswith(b"#EXTM3U") and bool(_media_lines(b)),
                 deadline, "the multivariant playlist")
    return url, body.decode("utf-8", "replace")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
