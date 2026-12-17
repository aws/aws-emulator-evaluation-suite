"""ts-source-id3-frames-reach-mediapackage-hls-segments."""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ts-source-id3-frames-reach-mediapackage-hls-segments"
GROUP = "data-plane"
SERVICES = ["medialive", "mediapackage"]

_PACKET = 188
_ID3_PID = 502
_METADATA_STREAM_TYPE = 0x15
_PTS_HZ = 90000


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """ID3 frames in a channel's transport-stream source pass through a MediaPackage output group with
    no setup, so the HLS segments the MediaPackage origin endpoint serves carry the same ID3 text.

    Reference: https://docs.aws.amazon.com/medialive/latest/ug/enable-passthrough-id3.html
    Reference: https://docs.aws.amazon.com/mediapackage/latest/ug/metadata-passthrough.html
    """
    from fidelity_tests_runner import require_tools

    require_tools("ffmpeg")
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + left - 240.0

    medialive = ctx.client("medialive")
    mp = ctx.client("mediapackage")
    marker = f"probe-{uuid.uuid4().hex}"

    bucket = _source_bucket(ctx)
    _put_source(ctx, bucket, "source.ts", _source_with_id3(marker))

    mp_channel_id = ctx.unique_name("sim2real-xsvc-mpch-")[:64]
    created = mp.create_channel(Id=mp_channel_id, Description="sim2real-xsvc id3 passthrough")
    ctx.on_cleanup(_teardown(lambda: mp.delete_channel(Id=mp_channel_id), "NotFoundException"))
    assert created["Id"] == mp_channel_id, f"channel id {created['Id']!r} is not {mp_channel_id!r}"

    endpoint_id = ctx.unique_name("sim2real-xsvc-mpoe-")[:64]
    endpoint = mp.create_origin_endpoint(
        Id=endpoint_id, ChannelId=mp_channel_id, HlsPackage={"SegmentDurationSeconds": 2},
        Whitelist=ctx.ingress_cidrs(),
    )
    ctx.on_cleanup(_teardown(lambda: mp.delete_origin_endpoint(Id=endpoint_id), "NotFoundException"))
    assert endpoint["ChannelId"] == mp_channel_id, (
        f"origin endpoint is attached to {endpoint['ChannelId']!r}, not {mp_channel_id!r}"
    )
    assert endpoint["Id"] == endpoint_id, f"origin endpoint id {endpoint['Id']!r} is not {endpoint_id!r}"
    assert not (p := ctx.published_url_mismatch(
        endpoint["Url"], labels=("mediapackage", ctx.region),
        path=r"/out/v1/[0-9a-f]{32}/index\.m3u8")), p
    read_url = mp.describe_origin_endpoint(Id=endpoint_id)["Url"]
    assert read_url == endpoint["Url"], "DescribeOriginEndpoint publishes a Url other than the created one"

    role_arn = _medialive_role(ctx, bucket)
    input_id = _ts_file_input(ctx, bucket, "source.ts")
    channel_id = _medialive_channel(ctx, role_arn, input_id, mp_channel_id, deadline)

    idle = _channel_state(medialive, channel_id, {"IDLE", "CREATE_FAILED"}, deadline)
    assert idle == "IDLE", f"channel settled in {idle!r}, expected IDLE"
    medialive.start_channel(ChannelId=channel_id)
    running = _channel_state(medialive, channel_id, {"RUNNING", "IDLE"}, deadline)
    assert running == "RUNNING", f"channel reached {running!r} after StartChannel, expected RUNNING"

    segment = _first_segment(ctx, endpoint["Url"], deadline)
    streams = _pmt_streams(segment)
    metadata_pids = [pid for pid, stype in streams.items() if stype == _METADATA_STREAM_TYPE]
    assert len(metadata_pids) == 1, (
        f"expected one timed-metadata stream (type 0x15) in the served segment, got {streams!r}"
    )
    carried = _pid_payload(segment, metadata_pids[0])
    assert b"ID3" in carried, (
        f"the metadata stream of the served segment holds no ID3 tag ({len(carried)} byte(s))"
    )
    assert marker.encode() in carried, (
        f"the served segment's ID3 data does not carry the source's marker {marker!r}: {carried[:120]!r}"
    )

    medialive.stop_channel(ChannelId=channel_id)
    stopped = _channel_state(medialive, channel_id, {"IDLE"}, deadline + 180.0)
    assert stopped == "IDLE", f"channel reached {stopped!r} after StopChannel, expected IDLE"


# ----- the source: an ffmpeg test pattern with ID3 frames muxed onto PID 502 -----
def _crc32_mpeg(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) if crc & 0x80000000 else (crc << 1)
            crc &= 0xFFFFFFFF
    return crc


def _payload(pkt: bytes) -> bytes:
    control = (pkt[3] >> 4) & 0x3
    start = 4 + (1 + pkt[4] if control & 0x2 else 0)
    return pkt[start:] if control & 0x1 else b""


def _pid(pkt: bytes) -> int:
    return ((pkt[1] & 0x1F) << 8) | pkt[2]


def _packets(stream: bytes):
    for off in range(0, len(stream) - _PACKET + 1, _PACKET):
        pkt = stream[off:off + _PACKET]
        if pkt[0] == 0x47:
            yield pkt


def _pmt_pid(stream: bytes) -> int:
    for pkt in _packets(stream):
        if _pid(pkt) == 0 and pkt[1] & 0x40:
            body = _payload(pkt)
            sec = body[1 + body[0]:]
            for i in range(8, 3 + (((sec[1] & 0x0F) << 8) | sec[2]) - 4, 4):
                if (sec[i] << 8) | sec[i + 1]:
                    return ((sec[i + 2] & 0x1F) << 8) | sec[i + 3]
    raise AssertionError("transport stream holds no PAT naming a program")


def _pmt_section(pkt: bytes) -> bytes:
    body = _payload(pkt)
    sec = body[1 + body[0]:]
    return sec[:3 + (((sec[1] & 0x0F) << 8) | sec[2])]


def _pmt_streams(stream: bytes) -> dict:
    """``{pid: stream_type}`` for the first PMT in ``stream``."""
    pmt = _pmt_pid(stream)
    for pkt in _packets(stream):
        if _pid(pkt) == pmt and pkt[1] & 0x40:
            sec = _pmt_section(pkt)
            info_len = ((sec[10] & 0x0F) << 8) | sec[11]
            i, end, found = 12 + info_len, len(sec) - 4, {}
            while i + 5 <= end:
                found[((sec[i + 1] & 0x1F) << 8) | sec[i + 2]] = sec[i]
                i += 5 + (((sec[i + 3] & 0x0F) << 8) | sec[i + 4])
            return found
    raise AssertionError(f"transport stream holds no PMT on PID {pmt}")


def _pid_payload(stream: bytes, pid: int) -> bytes:
    return b"".join(_payload(pkt) for pkt in _packets(stream) if _pid(pkt) == pid)


def _metadata_pmt(pkt: bytes) -> bytes:
    """The PMT packet ``pkt`` with an ID3 timed-metadata stream added on PID 502."""
    sec = _pmt_section(pkt)
    info_len = ((sec[10] & 0x0F) << 8) | sec[11]
    program = sec[3:5]
    es_loop = sec[12 + info_len:len(sec) - 4]
    id3 = b"ID3 "
    pointer = b"\x25\x0f\xff\xff" + id3 + b"\xff" + id3 + b"\x00\x1f" + program
    descriptor = b"\x26\x0d\xff\xff" + id3 + b"\xff" + id3 + b"\x00\x0f"
    entry = bytes([_METADATA_STREAM_TYPE, 0xE0 | (_ID3_PID >> 8), _ID3_PID & 0xFF,
                   0xF0, len(descriptor)]) + descriptor
    info = bytes([0xF0 | (len(pointer) >> 8), len(pointer) & 0xFF])
    body = program + sec[5:10] + info + pointer + es_loop + entry
    length = len(body) + 4
    section = bytes([0x02, 0xB0 | (length >> 8), length & 0xFF]) + body
    section += _crc32_mpeg(section).to_bytes(4, "big")
    header = bytes([pkt[0], pkt[1], pkt[2], (pkt[3] & 0xCF) | 0x10])
    data = b"\x00" + section
    assert len(data) <= _PACKET - 4, f"rewritten PMT is {len(data)} bytes, over one packet"
    return header + data + b"\xff" * (_PACKET - 4 - len(data))


def _pts_bytes(pts: int) -> bytes:
    return bytes([0x21 | ((pts >> 29) & 0x0E), (pts >> 22) & 0xFF, 0x01 | ((pts >> 14) & 0xFE),
                  (pts >> 7) & 0xFF, 0x01 | ((pts << 1) & 0xFE)])


def _read_pts(payload: bytes) -> int | None:
    if payload[:3] != b"\x00\x00\x01" or not payload[7] & 0x80:
        return None
    p = payload[9:14]
    return (((p[0] >> 1) & 0x7) << 30) | (p[1] << 22) | ((p[2] >> 1) << 15) | (p[3] << 7) | (p[4] >> 1)


def _syncsafe(n: int) -> bytes:
    return bytes([(n >> 21) & 0x7F, (n >> 14) & 0x7F, (n >> 7) & 0x7F, n & 0x7F])


def _id3_packet(text: str, pts: int, cc: int) -> bytes:
    """One TS packet holding a PES with an ID3v2.4 tag of one TXXX frame."""
    frame_body = b"\x03" + b"marker\x00" + text.encode()
    frame = b"TXXX" + _syncsafe(len(frame_body)) + b"\x00\x00" + frame_body
    tag = b"ID3\x04\x00\x00" + _syncsafe(len(frame)) + frame
    pes = b"\x00\x00\x01\xbd" + (8 + len(tag)).to_bytes(2, "big") + b"\x84\x80\x05"
    pes += _pts_bytes(pts) + tag
    stuffing = _PACKET - 4 - 1 - len(pes)
    adaptation = bytes([stuffing]) + (b"\x00" + b"\xff" * (stuffing - 1) if stuffing else b"")
    header = bytes([0x47, 0x40 | (_ID3_PID >> 8), _ID3_PID & 0xFF, 0x30 | (cc & 0x0F)])
    return header + adaptation + pes


def _source_with_id3(text: str) -> bytes:
    """A 20 s H.264/AAC transport stream with an ID3 frame carrying ``text`` once a second."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "plain.ts")
        proc = subprocess.run(
            ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
             "-f", "lavfi", "-i", "testsrc=size=640x360:rate=30:duration=20",
             "-f", "lavfi", "-i", "sine=frequency=880:duration=20",
             "-pix_fmt", "yuv420p", "-c:v", "libx264", "-profile:v", "main", "-b:v", "800k",
             "-g", "60", "-c:a", "aac", "-b:a", "96k", "-ar", "48000", "-ac", "2",
             "-f", "mpegts", path],
            capture_output=True, text=True, timeout=120,
        )
        assert proc.returncode == 0, f"ffmpeg exited {proc.returncode}: {proc.stderr[-400:]!r}"
        with open(path, "rb") as f:
            plain = f.read()
    pmt = _pmt_pid(plain)
    video = next(pid for pid, stype in _pmt_streams(plain).items() if stype == 0x1B)
    out, cc, next_mark, inserted = bytearray(), 0, None, 0
    for pkt in _packets(plain):
        pid = _pid(pkt)
        if pid == pmt and pkt[1] & 0x40:
            out += _metadata_pmt(pkt)
            continue
        out += pkt
        if pid == video and pkt[1] & 0x40:
            pts = _read_pts(_payload(pkt))
            if pts is not None and (next_mark is None or pts >= next_mark):
                out += _id3_packet(text, pts, cc)
                cc, inserted = cc + 1, inserted + 1
                next_mark = pts + _PTS_HZ
    assert inserted >= 15, f"only {inserted} ID3 frame(s) were muxed into the 20 s source"
    return bytes(out)


# ----- AWS resources -----
def _source_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-xsvc-id3-").lower().replace("_", "-")[:63].strip("-")
    kwargs = {"Bucket": name}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    return name


def _put_source(ctx, bucket: str, key: str, body: bytes) -> None:
    s3 = ctx.client("s3")
    s3.put_object(Bucket=bucket, Key=key, Body=body, ContentType="video/MP2T")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))


def _medialive_role(ctx, bucket: str) -> str:
    """A role MediaLive assumes to read the source and to look up the MediaPackage channel."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-mlrole-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "medialive.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "mediapackage:DescribeChannel", "Resource": "*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="source-and-destination",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="source-and-destination"),
        "NoSuchEntity"))
    return arn


def _ts_file_input(ctx, bucket: str, key: str) -> str:
    medialive = ctx.client("medialive")
    made = medialive.create_input(
        Name=ctx.unique_name("sim2real-xsvc-mlin-"), Type="TS_FILE",
        Sources=[{"Url": f"s3://{bucket}/{key}"}],
        Tags={"sim2real": CHECK},
    )["Input"]
    input_id = made["Id"]
    ctx.on_cleanup(_teardown(lambda: _delete_input(medialive, input_id), "NotFoundException"))
    assert re.fullmatch(r"[0-9]+", input_id), f"CreateInput returned a {len(input_id)}-char id, not digits"
    arn = rf"arn:aws[a-z-]*:medialive:{re.escape(ctx.region)}:{ctx.account}:input:{input_id}"
    assert re.fullmatch(arn, made["Arn"]), "the input's Arn does not name this Region, account and id"
    return input_id


def _input_state(medialive, input_id: str) -> str:
    try:
        return medialive.describe_input(InputId=input_id)["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "DELETED"
        raise


def _await(read, wanted: set, budget_s: float, what: str) -> str:
    """Poll ``read()`` every 2 s until it returns a state in ``wanted``."""
    deadline = time.monotonic() + budget_s
    while True:
        state = read()
        if state in wanted:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never reached {sorted(wanted)}, last state {state!r}")
        time.sleep(2)


def _delete_input(medialive, input_id: str) -> None:
    read = lambda: _input_state(medialive, input_id)  # noqa: E731
    if _await(read, {"DETACHED", "DELETED"}, 180.0, "input") == "DETACHED":
        medialive.delete_input(InputId=input_id)
    _await(read, {"DELETED"}, 120.0, "input")


def _encoder_settings() -> dict:
    return {
        "TimecodeConfig": {"Source": "EMBEDDED"},
        "AudioDescriptions": [{
            "Name": "aac", "AudioSelectorName": "default",
            "CodecSettings": {"AacSettings": {"Bitrate": 96000.0, "CodingMode": "CODING_MODE_2_0",
                                               "SampleRate": 48000.0}}}],
        "VideoDescriptions": [{
            "Name": "avc", "Width": 640, "Height": 360,
            "CodecSettings": {"H264Settings": {
                "Bitrate": 800000, "RateControlMode": "CBR", "FramerateControl": "SPECIFIED",
                "FramerateNumerator": 30, "FramerateDenominator": 1, "GopSize": 2.0,
                "GopSizeUnits": "SECONDS", "ParControl": "SPECIFIED", "ParNumerator": 1,
                "ParDenominator": 1}}}],
        "OutputGroups": [{
            "Name": "to-mediapackage",
            "OutputGroupSettings": {"MediaPackageGroupSettings": {
                "Destination": {"DestinationRefId": "mp"}}},
            "Outputs": [{
                "OutputName": "sd", "VideoDescriptionName": "avc",
                "AudioDescriptionNames": ["aac"],
                "OutputSettings": {"MediaPackageOutputSettings": {}}}]}],
    }


def _medialive_channel(ctx, role_arn: str, input_id: str, mp_channel_id: str, deadline: float) -> str:
    medialive = ctx.client("medialive")
    request = {
        "Name": ctx.unique_name("sim2real-xsvc-mlch-"),
        "ChannelClass": "SINGLE_PIPELINE",
        "RoleArn": role_arn,
        "InputAttachments": [{"InputAttachmentName": "source", "InputId": input_id,
                              "InputSettings": {"SourceEndBehavior": "LOOP"}}],
        "InputSpecification": {"Codec": "AVC", "MaximumBitrate": "MAX_10_MBPS", "Resolution": "SD"},
        "Destinations": [{"Id": "mp", "MediaPackageSettings": [{"ChannelId": mp_channel_id}]}],
        "EncoderSettings": _encoder_settings(),
        "Tags": {"sim2real": CHECK},
    }
    for attempt in range(10):
        try:
            channel = medialive.create_channel(**request)["Channel"]
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable yet.
            if "role" not in exc.response["Error"].get("Message", "").lower() or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    channel_id = channel["Id"]
    ctx.on_cleanup(_teardown(lambda: _delete_channel(medialive, channel_id), "NotFoundException"))
    assert re.fullmatch(r"[0-9]+", channel_id), f"CreateChannel returned a {len(channel_id)}-char id, not digits"
    arn = rf"arn:aws[a-z-]*:medialive:{re.escape(ctx.region)}:{ctx.account}:channel:{channel_id}"
    assert re.fullmatch(arn, channel["Arn"]), "the channel's Arn does not name this Region, account and id"
    return channel_id


def _channel_now(medialive, channel_id: str) -> str:
    try:
        return medialive.describe_channel(ChannelId=channel_id)["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "DELETED"
        raise


def _delete_channel(medialive, channel_id: str) -> None:
    read = lambda: _channel_now(medialive, channel_id)  # noqa: E731
    settled = {"IDLE", "RUNNING", "CREATE_FAILED", "UPDATE_FAILED", "DELETED"}
    if _await(read, settled, 300.0, "channel") == "RUNNING":
        medialive.stop_channel(ChannelId=channel_id)
        _await(read, {"IDLE", "DELETED"}, 300.0, "channel")
    if read() != "DELETED":
        medialive.delete_channel(ChannelId=channel_id)
    _await(read, {"DELETED"}, 300.0, "channel")


def _channel_state(medialive, channel_id: str, wanted: set, deadline: float) -> str:
    """Poll the channel until its state is one of ``wanted`` (provisioning and starting take minutes)."""
    while True:
        state = medialive.describe_channel(ChannelId=channel_id)["State"]
        if state in wanted:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"channel never reached {sorted(wanted)}, last state {state!r}")
        time.sleep(2)


# ----- the origin endpoint -----
def _fetch(ctx, url: str) -> tuple[int | None, bytes]:
    target, headers = ctx.endpoint_route(url)
    try:
        with urllib.request.urlopen(urllib.request.Request(target, headers=headers),
                                    timeout=20) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except urllib.error.URLError:
        return None, b""


def _uris(playlist: bytes) -> list[str]:
    return [ln.strip() for ln in playlist.decode("utf-8", "replace").splitlines()
            if ln.strip() and not ln.startswith("#")]


def _first_segment(ctx, main_url: str, deadline: float) -> bytes:
    """Poll the HLS endpoint until a media playlist lists a segment, then return that segment."""
    last = None
    while time.monotonic() < deadline:
        status, main = _fetch(ctx, main_url)
        last = status
        if status == 200 and _uris(main):
            child_url = urllib.parse.urljoin(main_url, _uris(main)[0])
            status, child = _fetch(ctx, child_url)
            last = status
            segments = _uris(child) if status == 200 else []
            if segments:
                seg_url = urllib.parse.urljoin(child_url, segments[-1])
                status, body = _fetch(ctx, seg_url)
                last = status
                if status == 200 and body[:1] == b"\x47":
                    return body
        time.sleep(2)
    raise AssertionError(f"the origin endpoint served no segment in time, last status {last!r}")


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
