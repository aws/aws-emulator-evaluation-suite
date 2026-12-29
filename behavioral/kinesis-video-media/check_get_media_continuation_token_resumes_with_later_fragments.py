"""get-media-continuation-token-resumes-with-later-fragments."""
from __future__ import annotations

import http.client
import json
import re
import time
import urllib.parse

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-media-continuation-token-resumes-with-later-fragments"
GROUP = "data-plane"
SERVICES = ["kinesis-video-media"]

_FRAGMENT_NUMBER = re.compile(r"[0-9]{1,128}")
_CONTINUATION_TOKEN = re.compile(r"[a-zA-Z0-9_.\-]{1,128}")
_READ_CFG = Config(read_timeout=30, connect_timeout=10, retries={"max_attempts": 1})


@tags("axis:happy-path", "cap:c2", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The continuation token served after the last fragment resumes there: read at once it
    serves no media, and after a second PutMedia it serves exactly the new frames, while the
    first fragment's token resumes with the second fragment and then the new frames.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_dataplane_StartSelector.html
    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_Fragment.html
    """
    kv = ctx.client("kinesisvideo")
    name, arn = _new_stream(ctx, kv, "sim2real-kvm-resume-")
    first = [f"{name}/early-{i}".encode() + bytes(32) for i in range(2)]
    first_numbers = _put_media(ctx, kv, arn, _matroska(first, [0, 600]), len(first))
    media = _media_client(ctx, kv, arn)

    status, _, events = _served(media, arn, {"StartSelectorType": "EARLIEST"}, len(first))
    assert status == 200, f"EARLIEST expected 200, got {status!r}"
    assert _frames(events) == first, "EARLIEST must serve the two ingested frames in order"
    tokens = _tag_values(events, "AWS_KINESISVIDEO_CONTINUATION_TOKEN")
    assert len(tokens) == len(first), (
        f"expected one continuation token per served fragment, got {tokens!r}"
    )
    for token in tokens:
        assert isinstance(token, str) and _CONTINUATION_TOKEN.fullmatch(token), (
            f"continuation token {token!r} is not 1 to 128 characters of [a-zA-Z0-9_.-]"
        )
    resume = tokens[-1]

    status, _, doc = _read(media, arn, {
        "StartSelectorType": "CONTINUATION_TOKEN", "ContinuationToken": resume})
    assert status == 200, f"CONTINUATION_TOKEN expected 200, got {status!r}"
    caught_up = _events(doc)
    assert _frames(caught_up) == [], (
        f"nothing was ingested after the token, yet {len(_frames(caught_up))} frames were served"
    )

    later = [f"{name}/late-{i}".encode() + bytes(32) for i in range(2)]
    later_numbers = _put_media(ctx, kv, arn, _matroska(later, [0, 600]), len(later))
    assert int(later_numbers[0]) > int(first_numbers[-1]), (
        f"later fragment {later_numbers[0]!r} must number above {first_numbers[-1]!r}"
    )
    status, _, resumed = _served(media, arn, {
        "StartSelectorType": "CONTINUATION_TOKEN", "ContinuationToken": resume}, len(later))
    assert status == 200, f"CONTINUATION_TOKEN expected 200, got {status!r}"
    assert _frames(resumed) == later, (
        f"the token must resume with exactly the later frames, got "
        f"{[f[:40] for f in _frames(resumed)]!r}"
    )
    assert _tag_values(resumed, "AWS_KINESISVIDEO_FRAGMENT_NUMBER") == later_numbers, (
        f"resumed fragment numbers {_tag_values(resumed, 'AWS_KINESISVIDEO_FRAGMENT_NUMBER')!r} differ from {later_numbers!r}"
    )

    expected = first[1:] + later
    status, _, from_first = _served(media, arn, {
        "StartSelectorType": "CONTINUATION_TOKEN", "ContinuationToken": tokens[0]},
        len(expected))
    assert status == 200, f"CONTINUATION_TOKEN of the first fragment expected 200, got {status!r}"
    assert _frames(from_first) == expected, (
        f"the first fragment's token must resume with the second fragment and then the later "
        f"frames, got {[f[:40] for f in _frames(from_first)]!r}"
    )
    assert (_tag_values(from_first, "AWS_KINESISVIDEO_FRAGMENT_NUMBER")
            == first_numbers[1:] + later_numbers), (
        f"fragment numbers resumed from the first token "
        f"{_tag_values(from_first, 'AWS_KINESISVIDEO_FRAGMENT_NUMBER')!r} differ from "
        f"{first_numbers[1:] + later_numbers!r}"
    )


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; anything but the resource's not-found code raises."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _new_stream(ctx, kv, prefix):
    """Create a one-hour-retention stream, register its delete and wait for ACTIVE."""
    name = ctx.unique_name(prefix)
    arn = kv.create_stream(
        StreamName=name, DataRetentionInHours=1, MediaType="video/h264", Tags={"sim2real": CHECK}
    )["StreamARN"]
    ctx.on_cleanup(_teardown(lambda a=arn: kv.delete_stream(StreamARN=a),
                             "ResourceNotFoundException"))
    arn_form = (f"arn:[^:]+:kinesisvideo:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
                f"stream/{re.escape(name)}/[0-9]+")
    assert isinstance(arn, str) and re.fullmatch(arn_form, arn), (
        f"CreateStream StreamARN {arn!r} is not this account's stream ARN for {name!r}"
    )
    deadline = time.monotonic() + 120
    status = None
    while time.monotonic() < deadline:
        status = kv.describe_stream(StreamARN=arn)["StreamInfo"]["Status"]
        if status == "ACTIVE":
            return name, arn
        time.sleep(2)
    raise AssertionError(f"stream {name!r} did not reach ACTIVE; last status {status!r}")


def _media_client(ctx, kv, arn):
    endpoint = _data_endpoint(kv, arn, "GET_MEDIA")
    return ctx.client("kinesis-video-media", endpoint_url=ctx.endpoint_url(endpoint),
                      config=_READ_CFG)


def _data_endpoint(kv, arn, api_name):
    """The DataEndpoint GetDataEndpoint names for ``api_name``: an absolute URL with a host."""
    endpoint = kv.get_data_endpoint(StreamARN=arn, APIName=api_name)["DataEndpoint"]
    parts = urllib.parse.urlparse(endpoint) if isinstance(endpoint, str) else None
    assert parts and parts.scheme in ("https", "http") and parts.hostname and (
        parts.path in ("", "/") and not parts.query and endpoint == endpoint.strip()
    ), f"GetDataEndpoint {api_name} DataEndpoint {endpoint!r} is not an absolute http(s) URL"
    return endpoint


def _read(media, arn, selector):
    """GetMedia's HTTP status, ContentType and the whole served document."""
    resp = media.get_media(StreamARN=arn, StartSelector=selector)
    body = resp["Payload"]
    try:
        data = body.read()
    finally:
        body.close()
    return resp["ResponseMetadata"]["HTTPStatusCode"], resp["ContentType"], data


def _served(media, arn, selector, count):
    """GetMedia read again until it serves ``count`` frames; a just-persisted fragment may lag."""
    last = None
    for _ in range(6):
        status, content_type, doc = _read(media, arn, selector)
        last = (status, content_type, _events(doc))
        if status == 200 and len(_frames(last[2])) >= count:
            return last
        time.sleep(2)
    raise AssertionError(
        f"GetMedia {selector['StartSelectorType']} never served {count} frames; last answer "
        f"status {last[0]!r} with {len(_frames(last[2]))} frames"
    )


# --- Matroska ------------------------------------------------------------------------
# Each Cluster opens with a key frame, so Kinesis Video Streams stores each one as a fragment.

def _size_bytes(n):
    width = 1
    while n >= (1 << (7 * width)) - 1:
        width += 1
    return ((1 << (7 * width)) | n).to_bytes(width, "big")


def _u(n):
    return n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


def _e(eid, body):
    return bytes.fromhex(eid) + _size_bytes(len(body)) + body


class _Bits:
    """An H.264 RBSP bit writer with Exp-Golomb codes and emulation prevention."""

    def __init__(self):
        self.bits = []

    def put(self, value, width):
        self.bits += [(value >> (width - 1 - i)) & 1 for i in range(width)]

    def ue(self, value):
        code = value + 1
        self.put(0, code.bit_length() - 1)
        self.put(code, code.bit_length())

    def rbsp(self):
        self.bits.append(1)
        while len(self.bits) % 8:
            self.bits.append(0)
        raw = bytes(int("".join(map(str, self.bits[i:i + 8])), 2)
                    for i in range(0, len(self.bits), 8))
        out, zeros = bytearray(), 0
        for byte in raw:
            if zeros >= 2 and byte <= 3:
                out.append(3)
                zeros = 0
            out.append(byte)
            zeros = zeros + 1 if byte == 0 else 0
        return bytes(out)


def _avc_config():
    """An avcC record holding the SPS and PPS of a 640x480 baseline H.264 stream."""
    sps = _Bits()
    sps.put(66, 8)
    sps.put(0, 8)
    sps.put(30, 8)
    for v in (0, 0, 2, 1):
        sps.ue(v)
    sps.put(0, 1)
    sps.ue(39)
    sps.ue(29)
    sps.put(0b110, 3)
    sps.put(0, 1)
    sps_nal = b"\x67" + sps.rbsp()
    pps = _Bits()
    for v in (0, 0):
        pps.ue(v)
    pps.put(0, 2)
    for v in (0, 0, 0):
        pps.ue(v)
    pps.put(0, 3)
    for v in (0, 0, 0):
        pps.ue(v)
    pps.put(0b100, 3)
    pps_nal = b"\x68" + pps.rbsp()
    return (bytes([1, 66, 0, 30, 0xFF, 0xE1]) + len(sps_nal).to_bytes(2, "big") + sps_nal
            + b"\x01" + len(pps_nal).to_bytes(2, "big") + pps_nal)


def _matroska(frames, offsets_ms):
    """A Matroska document with one key frame per Cluster at the given millisecond offsets."""
    ebml = _e("1A45DFA3", _e("4286", _u(1)) + _e("42F7", _u(1)) + _e("42F2", _u(4))
              + _e("42F3", _u(8)) + _e("4282", b"matroska") + _e("4287", _u(2))
              + _e("4285", _u(2)))
    info = _e("1549A966", _e("2AD7B1", _u(1_000_000)) + _e("4D80", b"check-muxer")
              + _e("5741", b"check-writer"))
    video = _e("E0", _e("B0", _u(640)) + _e("BA", _u(480)))
    track = _e("AE", _e("D7", _u(1)) + _e("73C5", _u(7)) + _e("83", _u(1))
               + _e("86", b"V_MPEG4/ISO/AVC") + _e("63A2", _avc_config()) + video)
    segment = info + _e("1654AE6B", track)
    for frame, offset in zip(frames, offsets_ms):
        segment += _e("1F43B675", _e("E7", _u(offset)) + _e("A3", b"\x81\x00\x00\x80" + frame))
    return ebml + bytes.fromhex("18538067") + b"\x01" + b"\xff" * 7 + segment


# --- reading the served document ------------------------------------------------------
_CONTAINERS = {0x18538067, 0x1F43B675, 0x1254C367, 0x7373, 0x67C8, 0xA0}
_TOP_LEVEL = {0x1A45DFA3, 0x18538067}


def _vint(buf, pos, keep_marker):
    first = buf[pos]
    width = 1
    while width <= 8 and not first & (0x80 >> (width - 1)):
        width += 1
    assert width <= 8, f"invalid EBML length byte {first:#x} at offset {pos}"
    value = first if keep_marker else first & ((0x80 >> (width - 1)) - 1)
    for b in buf[pos + 1:pos + width]:
        value = (value << 8) | b
    return value, width, pos + width


def _events(buf):
    """('frame', bytes) and ('tag', name, value) items of a Matroska stream, in document order."""
    out = []
    _scan(buf, 0, len(buf), out, top=True)
    return out


def _scan(buf, pos, end, out, top):
    while pos < end:
        start = pos
        eid, _, pos = _vint(buf, pos, keep_marker=True)
        if not top and eid in _TOP_LEVEL:
            return start
        size, width, pos = _vint(buf, pos, keep_marker=False)
        unknown = size == (1 << (7 * width)) - 1
        stop = end if unknown else min(end, pos + size)
        if eid == 0x67C8:
            out.append(_simple_tag(buf, pos, stop))
            pos = stop
        elif eid in _CONTAINERS:
            inner = _scan(buf, pos, stop, out, top=False)
            pos = inner if unknown else stop
        else:
            if eid in (0xA3, 0xA1):
                out.append(("frame", bytes(buf[pos + 4:stop])))
            pos = stop
    return pos


def _simple_tag(buf, pos, stop):
    name = value = None
    while pos < stop:
        eid, _, pos = _vint(buf, pos, keep_marker=True)
        size, _, pos = _vint(buf, pos, keep_marker=False)
        if eid == 0x45A3:
            name = bytes(buf[pos:pos + size]).decode()
        elif eid == 0x4487:
            value = bytes(buf[pos:pos + size]).decode()
        pos += size
    return ("tag", name, value)


def _tag_values(events, name):
    return [ev[2] for ev in events if ev[0] == "tag" and ev[1] == name]


def _frames(events):
    return [ev[1] for ev in events if ev[0] == "frame"]


# --- PutMedia --------------------------------------------------------------------------
# No SDK models PutMedia, so the request is signed with SigV4 and sent over HTTP(S) to the
# ingest endpoint GetDataEndpoint names for the stream.

class _UnsignedPayload(SigV4Auth):
    def payload(self, request):
        return "UNSIGNED-PAYLOAD"


def _put_media(ctx, kv, arn, body, fragments):
    """Send ``body`` and read acknowledgements until ``fragments`` are PERSISTED or one fails."""
    endpoint = _data_endpoint(kv, arn, "PUT_MEDIA")
    url = urllib.parse.urlparse(ctx.endpoint_url(endpoint))
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="POST", url=f"{url.scheme}://{url.netloc}/putMedia", data=body,
                     headers={"x-amzn-stream-arn": arn,
                              "x-amzn-fragment-timecode-type": "RELATIVE",
                              "x-amzn-producer-start-timestamp": f"{time.time():.3f}",
                              "x-amz-content-sha256": "UNSIGNED-PAYLOAD"})
    _UnsignedPayload(creds, "kinesisvideo", ctx.region).add_auth(req)
    conn_type = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
    conn = conn_type(url.netloc, timeout=30)
    try:
        conn.request("POST", "/putMedia", body=body, headers=dict(req.headers.items()))
        resp = conn.getresponse()
        assert resp.status == 200, f"PutMedia answered HTTP {resp.status}: {resp.read()[:300]!r}"
        acks, pending, decoder = [], "", json.JSONDecoder()
        while sum(a.get("EventType") == "PERSISTED" for a in acks) < fragments:
            if any(a.get("EventType") == "ERROR" for a in acks):
                break
            chunk = resp.read1(4096)
            if not chunk:
                break
            pending += chunk.decode("utf-8", "replace")
            while pending.strip():
                pending = pending.lstrip()
                try:
                    obj, used = decoder.raw_decode(pending)
                except ValueError:
                    break
                acks.append(obj)
                pending = pending[used:]
    finally:
        conn.close()
    persisted = [a["FragmentNumber"] for a in acks if a.get("EventType") == "PERSISTED"]
    assert len(persisted) == fragments, (
        f"expected {fragments} PERSISTED acknowledgements, got {len(persisted)} in {acks!r}"
    )
    for number in persisted:
        assert isinstance(number, str) and _FRAGMENT_NUMBER.fullmatch(number), (
            f"acknowledged FragmentNumber {number!r} is not 1 to 128 digits"
        )
    assert all(int(a) < int(b) for a, b in zip(persisted, persisted[1:])), (
        f"acknowledged fragment numbers are not strictly increasing: {persisted!r}"
    )
    return persisted


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
