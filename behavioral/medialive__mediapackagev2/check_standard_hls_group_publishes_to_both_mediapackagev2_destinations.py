"""standard-hls-group-publishes-to-both-mediapackagev2-destinations."""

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

CHECK = "standard-hls-group-publishes-to-both-mediapackagev2-destinations"
GROUP = "cross-service"
SERVICES = ["medialive", "mediapackagev2"]

#: Every MPEG-TS packet is 188 bytes long and opens with this sync byte.
_SYNC = 0x47
_PACKET = 188


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A standard channel's HLS group with two MediaPackage v2 URLs publishes through both
    pipelines: each URL's MediaPackage channel then serves playable HLS from its own endpoint.

    Reference: https://docs.aws.amazon.com/medialive/latest/ug/origin-server-hls-empv2.html
    """
    from fidelity_tests_runner import require_tools

    require_tools("ffmpeg")
    mp = ctx.client("mediapackagev2")
    ml = ctx.client("medialive")

    group = ctx.unique_name()
    mp.create_channel_group(ChannelGroupName=group, Tags={"check": CHECK})
    ctx.on_cleanup(_teardown(lambda: mp.delete_channel_group(ChannelGroupName=group),
                             "ResourceNotFoundException"))
    first = _packager_channel(ctx, mp, group)
    second = _packager_channel(ctx, mp, group)
    url_a = _ingest_url(first, group, "1")
    url_b = _ingest_url(second, group, "2")

    bucket = _source_bucket(ctx)
    role_arn = _encoder_role(ctx, bucket, [first["Arn"], second["Arn"]])
    input_id = _standard_file_input(ctx, ml, bucket)
    channel_id = _encoder_channel(ctx, ml, role_arn, input_id, [url_a, url_b])

    assert _settle(ml, channel_id, {"IDLE", "CREATE_FAILED"}, 240.0) == "IDLE", (
        f"channel {channel_id} did not settle IDLE after create"
    )
    ml.start_channel(ChannelId=channel_id)
    state = _settle(ml, channel_id, {"RUNNING", "IDLE", "CREATE_FAILED"}, 420.0)
    assert state == "RUNNING", f"channel did not reach RUNNING after StartChannel, got {state!r}"
    described = ml.describe_channel(ChannelId=channel_id)
    assert described["PipelinesRunningCount"] == 2, (
        f"a standard channel runs two pipelines, got {described['PipelinesRunningCount']!r}"
    )

    for label, made in (("first", first), ("second", second)):
        segment = _served_segment(ctx, made["Manifest"], 300.0)
        assert len(segment) >= 2 * _PACKET, (
            f"{label} destination served a {len(segment)}-byte segment, under two TS packets"
        )
        assert segment[0] == _SYNC and segment[_PACKET] == _SYNC, (
            f"{label} destination segment is not MPEG-TS: bytes 0 and {_PACKET} are "
            f"{segment[0]:#x} and {segment[_PACKET]:#x}"
        )


def _packager_channel(ctx, mp, group: str) -> dict:
    """An HLS-input MediaPackage v2 channel with one TS origin endpoint; returns its name, ARN,
    ingest endpoints and the endpoint's HLS manifest URL."""
    name = ctx.unique_name()
    made = mp.create_channel(ChannelGroupName=group, ChannelName=name, InputType="HLS",
                             Tags={"check": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: mp.delete_channel(ChannelGroupName=group, ChannelName=name),
        "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:mediapackagev2:{re.escape(ctx.region)}:{ctx.account}:"
        rf"channelGroup/{re.escape(group)}/channel/{re.escape(name)}", made["Arn"]), (
        "CreateChannel returned an ARN not of the channelGroup/<group>/channel/<name> form"
    )
    endpoint = ctx.unique_name()
    origin = mp.create_origin_endpoint(
        ChannelGroupName=group, ChannelName=name, OriginEndpointName=endpoint,
        ContainerType="TS", Segment={"SegmentDurationSeconds": 4},
        HlsManifests=[{"ManifestName": "playlist", "ManifestWindowSeconds": 60}],
        Tags={"check": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: mp.delete_origin_endpoint(ChannelGroupName=group, ChannelName=name,
                                          OriginEndpointName=endpoint),
        "ResourceNotFoundException"))
    manifests = origin.get("HlsManifests", [])
    assert len(manifests) == 1, f"origin endpoint returned {len(manifests)} HLS manifests, not 1"
    url = urllib.parse.urlsplit(manifests[0]["Url"])
    assert url.scheme == "https" and url.path.split("/")[-4:] == [
        group, name, endpoint, "playlist.m3u8"], (
        "the manifest URL does not end in <group>/<channel>/<endpoint>/playlist.m3u8"
    )
    return {"Name": name, "Arn": made["Arn"], "Ingest": made["IngestEndpoints"],
            "Manifest": manifests[0]["Url"]}


def _ingest_url(made: dict, group: str, endpoint_id: str) -> str:
    urls = [e["Url"] for e in made["Ingest"] if e.get("Id") == endpoint_id]
    assert len(urls) == 1, (
        f"expected one ingest endpoint with Id {endpoint_id!r}, got "
        f"{[e.get('Id') for e in made['Ingest']]!r}"
    )
    url = urllib.parse.urlsplit(urls[0])
    labels = [part for part in url.path.split("/") if part]
    assert url.scheme == "https" and labels[-4:-1] == [group, endpoint_id, made["Name"]], (
        f"ingest endpoint {endpoint_id} is not an https URL under <group>/{endpoint_id}/<channel>"
    )
    return urls[0]


def _source_bucket(ctx) -> str:
    """A private bucket holding a short synthetic clip under two keys, one per input source."""
    s3 = ctx.client("s3")
    name = ctx.unique_name()
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "check", "Value": CHECK}]})
    clip = _synthetic_clip()
    for key in ("a.mp4", "b.mp4"):
        s3.put_object(Bucket=name, Key=key, Body=clip, ContentType="video/mp4")
        ctx.on_cleanup(_teardown(lambda k=key: s3.delete_object(Bucket=name, Key=k), "NoSuchKey"))
    return name


def _synthetic_clip() -> bytes:
    """Twelve seconds of SMPTE bars and a tone, H.264 and AAC, rendered locally."""
    with tempfile.TemporaryDirectory() as work:
        path = os.path.join(work, "bars.mp4")
        cmd = ["ffmpeg", "-nostdin", "-y",
               "-f", "lavfi", "-i", "smptebars=size=416x240:rate=25:duration=12",
               "-f", "lavfi", "-i", "sine=frequency=660:sample_rate=48000:duration=12",
               "-c:v", "libx264", "-pix_fmt", "yuv420p", "-g", "50", "-b:v", "400k",
               "-c:a", "aac", "-b:a", "96k", "-movflags", "+faststart", path]
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
        assert done.returncode == 0, f"ffmpeg could not render the clip: {done.stderr[-600:]}"
        with open(path, "rb") as fh:
            return fh.read()


def _encoder_role(ctx, bucket: str, packager_arns: list) -> str:
    """A role MediaLive assumes to read the clip and push HLS to both MediaPackage channels."""
    iam = ctx.client("iam")
    name = ctx.unique_name()
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "medialive.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "check", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["mediapackagev2:PutObject"], "Resource": packager_arns},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="encoder-access",
                        PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="encoder-access"),
        "NoSuchEntity"))
    return arn


def _standard_file_input(ctx, ml, bucket: str) -> str:
    """A pull MP4 input with two sources, which makes it a standard-class input."""
    made = ml.create_input(
        Name=ctx.unique_name(), Type="MP4_FILE",
        Sources=[{"Url": f"s3://{bucket}/a.mp4"}, {"Url": f"s3://{bucket}/b.mp4"}],
        Tags={"check": CHECK},
    )["Input"]
    assert re.fullmatch(r"\d+", made["Id"]), "CreateInput returned a non-numeric input Id"
    ctx.on_cleanup(_teardown(lambda i=made["Id"]: _remove_input(ml, i), "NotFoundException"))
    return made["Id"]


def _remove_input(ml, input_id: str) -> None:
    """Delete the input once no channel holds it, and wait for DELETED."""
    deadline = time.monotonic() + 240.0
    asked = False
    while True:
        state = ml.describe_input(InputId=input_id)["State"]
        if state == "DELETED":
            return
        if state == "DETACHED" and not asked:
            ml.delete_input(InputId=input_id)
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"input {input_id} still {state!r} at the end of its teardown")
        time.sleep(2)


def _encoder_settings() -> dict:
    return {
        "TimecodeConfig": {"Source": "SYSTEMCLOCK"},
        "AudioDescriptions": [{
            "Name": "tone", "AudioSelectorName": "default",
            "CodecSettings": {"AacSettings": {"Bitrate": 96000.0, "SampleRate": 48000.0,
                                               "CodingMode": "CODING_MODE_2_0"}}}],
        "VideoDescriptions": [{
            "Name": "bars", "Width": 416, "Height": 240,
            "CodecSettings": {"H264Settings": {
                "RateControlMode": "CBR", "Bitrate": 500000,
                "FramerateControl": "SPECIFIED", "FramerateNumerator": 25,
                "FramerateDenominator": 1, "GopSize": 2.0, "GopSizeUnits": "SECONDS",
                "ParControl": "SPECIFIED", "ParNumerator": 1, "ParDenominator": 1}}}],
        "OutputGroups": [{
            "Name": "packager",
            "OutputGroupSettings": {"HlsGroupSettings": {
                "Destination": {"DestinationRefId": "packager"},
                "HlsCdnSettings": {"HlsBasicPutSettings": {
                    "ConnectionRetryInterval": 2, "NumRetries": 5, "FilecacheDuration": 300,
                    "RestartDelay": 15}},
                "SegmentLength": 2, "Mode": "LIVE", "ManifestDurationFormat": "INTEGER"}},
            "Outputs": [{
                "OutputName": "bars-tone", "VideoDescriptionName": "bars",
                "AudioDescriptionNames": ["tone"],
                "OutputSettings": {"HlsOutputSettings": {
                    "NameModifier": "_sd",
                    "HlsSettings": {"StandardHlsSettings": {"M3u8Settings": {}}}}}}]}],
    }


def _encoder_channel(ctx, ml, role_arn: str, input_id: str, urls: list) -> str:
    request = {
        "Name": ctx.unique_name(),
        "ChannelClass": "STANDARD",
        "RoleArn": role_arn,
        "InputAttachments": [{"InputAttachmentName": "clip", "InputId": input_id,
                              "InputSettings": {"SourceEndBehavior": "LOOP"}}],
        "InputSpecification": {"Codec": "AVC", "Resolution": "SD",
                               "MaximumBitrate": "MAX_10_MBPS"},
        "Destinations": [{"Id": "packager", "Settings": [{"Url": u} for u in urls]}],
        "EncoderSettings": _encoder_settings(),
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
    ctx.on_cleanup(_teardown(lambda c=made["Id"]: _remove_channel(ml, c), "NotFoundException"))
    assert re.fullmatch(r"\d+", made["Id"]), "CreateChannel returned a non-numeric channel Id"
    return made["Id"]


def _remove_channel(ml, channel_id: str) -> None:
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


def _served_segment(ctx, published: str, cap_s: float) -> bytes:
    """Follow the endpoint's multivariant playlist to a child playlist and return one segment,
    polling each hop until it answers 200 or the deadline passes."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    deadline = time.monotonic() + cap
    top = ctx.endpoint_url(published)
    seen = None
    while True:
        status, body = _signed_get(ctx, top)
        seen = (status, body[:160])
        if status == 200 and body.startswith(b"#EXTM3U") and _media_lines(body):
            child = urllib.parse.urljoin(top, _media_lines(body)[0])
            c_status, c_body = _signed_get(ctx, child)
            seen = (c_status, c_body[:160])
            if c_status == 200 and b"#EXTINF" in c_body and _media_lines(c_body):
                seg = urllib.parse.urljoin(child, _media_lines(c_body)[0])
                s_status, s_body = _signed_get(ctx, seg)
                seen = (s_status, s_body[:160])
                if s_status == 200:
                    return s_body
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint never served a playlist and segment; last {seen!r}")
        time.sleep(2)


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
