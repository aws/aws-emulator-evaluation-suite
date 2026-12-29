"""get-media-earliest-selector-with-after-fragment-number-rejected."""
from __future__ import annotations

import http.client
import json
import re
import ssl
import time
import urllib.parse

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-media-earliest-selector-with-after-fragment-number-rejected"
GROUP = "data-plane"
SERVICES = ["kinesis-video-media"]

_FRAGMENTS = 3
_CLUSTER_STEP_MS = 1000
_READ_CONFIG = Config(read_timeout=30, connect_timeout=10, retries={"max_attempts": 1})
# H.264 AVCC configuration record for a 320x240 baseline picture.
_CODEC_PRIVATE = bytes.fromhex("0142c00dffe1000c6742c00d95a0a0fd0100068ce06e2c80")
_FRAGMENT_TAG = "AWS_KINESISVIDEO_FRAGMENT_NUMBER"
_TOKEN_TAG = "AWS_KINESISVIDEO_CONTINUATION_TOKEN"
_FRAGMENT_NUMBER = re.compile(r"[0-9]{1,128}")


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """EARLIEST takes no further selector input: GetMedia refuses EARLIEST beside an
    AfterFragmentNumber with InvalidArgumentException, while FRAGMENT_NUMBER accepts that value."""
    kv = ctx.client("kinesisvideo")
    arn = _new_stream(ctx, kv)
    seed = ctx.unique_name("e").encode()
    frames = [seed + b"|earliest-%d|" % n + bytes(100) for n in range(_FRAGMENTS)]
    persisted = _ingest(ctx, kv, arn, frames)
    ordered = [persisted[n * _CLUSTER_STEP_MS] for n in range(_FRAGMENTS)]
    assert len(set(ordered)) == _FRAGMENTS, f"expected {_FRAGMENTS} fragments, got {persisted!r}"

    plain = [c["number"] for c in _read_chunks(ctx, kv, arn, {"StartSelectorType": "EARLIEST"}, _FRAGMENTS)]
    assert plain == ordered, f"EARLIEST returned chunks {plain!r}, expected {ordered!r}"

    media = ctx.client("kinesis-video-media",
                       endpoint_url=ctx.endpoint_url(_endpoint(kv, arn, "GET_MEDIA")),
                       config=_READ_CONFIG)
    pivot = ordered[1]
    got = _refusal(lambda: media.get_media(
        StreamARN=arn,
        StartSelector={"StartSelectorType": "EARLIEST", "AfterFragmentNumber": pivot},
    ))
    expected = (
        "InvalidArgumentException",
        f"FRAGMENT_NUMBER can NOT be specified with EARLIEST : StartSelector(startSelectorType="
        f"EARLIEST, afterFragmentNumber={pivot}, startTimestamp=null, continuationToken=null)",
    )
    assert got == expected, f"EARLIEST beside AfterFragmentNumber gave {got!r}, expected {expected!r}"

    neighbour = {"StartSelectorType": "FRAGMENT_NUMBER", "AfterFragmentNumber": pivot}
    after = [c["number"] for c in _read_chunks(ctx, kv, arn, neighbour, _FRAGMENTS - 2)]
    assert after == ordered[2:], (
        f"FRAGMENT_NUMBER after {pivot!r} returned chunks {after!r}, expected {ordered[2:]!r}"
    )
    again = [c["number"] for c in _read_chunks(ctx, kv, arn, {"StartSelectorType": "EARLIEST"}, _FRAGMENTS)]
    assert again == ordered, f"after the refusal EARLIEST returned {again!r}, expected {ordered!r}"

def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected GetMedia to be refused, but it succeeded: {result!r}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _new_stream(ctx, kv):
    """A one-hour-retention stream of the check's own, ACTIVE, deleted at the end."""
    name = ctx.unique_name("sim2real-kvm-extra-")
    arn = kv.create_stream(
        StreamName=name, DataRetentionInHours=1, MediaType="video/h264", Tags={"sim2real": CHECK}
    )["StreamARN"]

    def _drop():
        try:
            kv.delete_stream(StreamARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop)
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 60)))
    while True:
        status = kv.describe_stream(StreamARN=arn)["StreamInfo"]["Status"]
        if status == "ACTIVE":
            return arn
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {name!r} stayed {status!r} instead of becoming ACTIVE")
        time.sleep(2)


def _endpoint(kv, arn, api):
    url = kv.get_data_endpoint(StreamARN=arn, APIName=api)["DataEndpoint"]
    assert url.startswith(("https://", "http://")), f"GetDataEndpoint({api}) gave {url!r}"
    return url


# Matroska: one Segment of unknown size; each Cluster becomes one stored fragment.
def _vsize(n):
    for width in range(1, 9):
        if n < (1 << (7 * width)) - 1:
            return (n | (1 << (7 * width))).to_bytes(width, "big")
    raise AssertionError(f"size {n} is too large for an EBML length")


def _uint(n):
    return n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


def _el(eid, body):
    return eid + _vsize(len(body)) + body


def _matroska(frames):
    ebml = _el(b"\x1a\x45\xdf\xa3", _el(b"\x42\x86", _uint(1)) + _el(b"\x42\xf7", _uint(1))
               + _el(b"\x42\xf2", _uint(4)) + _el(b"\x42\xf3", _uint(8))
               + _el(b"\x42\x82", b"matroska") + _el(b"\x42\x87", _uint(2))
               + _el(b"\x42\x85", _uint(2)))
    info = _el(b"\x15\x49\xa9\x66", _el(b"\x2a\xd7\xb1", _uint(1_000_000))
               + _el(b"\x4d\x80", b"check-writer") + _el(b"\x57\x41", b"check-writer"))
    video = _el(b"\xe0", _el(b"\xb0", _uint(320)) + _el(b"\xba", _uint(240)))
    track = _el(b"\xae", _el(b"\xd7", _uint(1)) + _el(b"\x73\xc5", _uint(7)) + _el(b"\x83", _uint(1))
                + _el(b"\x86", b"V_MPEG4/ISO/AVC") + _el(b"\x63\xa2", _CODEC_PRIVATE) + video)
    body = ebml + b"\x18\x53\x80\x67\x01\xff\xff\xff\xff\xff\xff\xff" + info
    body += _el(b"\x16\x54\xae\x6b", track)
    for n, frame in enumerate(frames):
        block = b"\x81\x00\x00\x80" + frame  # track 1, relative timecode 0, keyframe
        cluster = _el(b"\xe7", _uint(n * _CLUSTER_STEP_MS)) + _el(b"\xa3", block)
        body += _el(b"\x1f\x43\xb6\x75", cluster)
    return body


class _StreamingSigner(SigV4Auth):
    """PutMedia bodies are streamed, so the signature covers the literal UNSIGNED-PAYLOAD."""

    def payload(self, request):
        return "UNSIGNED-PAYLOAD"


def _ingest(ctx, kv, arn, frames):
    """PutMedia the frames as one fragment each: {fragment timecode: persisted fragment number}."""
    url = urllib.parse.urlparse(ctx.endpoint_url(_endpoint(kv, arn, "PUT_MEDIA")))
    payload = _matroska(frames)
    request = AWSRequest(method="POST", url=f"{url.scheme}://{url.netloc}/putMedia", data=payload,
                         headers={"x-amzn-stream-arn": arn,
                                  "x-amzn-fragment-timecode-type": "RELATIVE",
                                  "x-amzn-producer-start-timestamp": f"{time.time():.3f}",
                                  "Content-Type": "application/octet-stream",
                                  "x-amz-content-sha256": "UNSIGNED-PAYLOAD"})
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    _StreamingSigner(creds, "kinesisvideo", ctx.region).add_auth(request)
    if url.scheme == "https":
        conn = http.client.HTTPSConnection(url.netloc, timeout=20,
                                           context=_ssl_context(ctx.http_verify))
    else:
        conn = http.client.HTTPConnection(url.netloc, timeout=20)
    numbers, acks, pending = {}, [], b""
    try:
        conn.request("POST", "/putMedia", body=payload, headers=dict(request.headers.items()))
        response = conn.getresponse()
        assert response.status == 200, (
            f"PutMedia answered HTTP {response.status}: {response.read(300)!r}"
        )
        deadline = time.monotonic() + 60
        while len(numbers) < len(frames) and time.monotonic() < deadline:
            data = response.read1(4096)
            if not data:
                break
            pending += data
            *lines, pending = pending.split(b"\n")
            for line in filter(None, (raw.strip() for raw in lines)):
                ack = json.loads(line)
                acks.append(ack)
                assert ack.get("EventType") != "ERROR", f"PutMedia reported an error ack {ack!r}"
                if ack.get("EventType") == "PERSISTED":
                    number = ack.get("FragmentNumber")
                    assert isinstance(number, str) and _FRAGMENT_NUMBER.fullmatch(number), (
                        f"PERSISTED ack carried FragmentNumber {number!r}, expected 1-128 digits"
                    )
                    numbers[ack["FragmentTimecode"]] = number
    finally:
        conn.close()
    assert numbers, f"no PERSISTED acknowledgement arrived; acks were {acks!r}"
    return numbers


_DESCEND = {0x18538067, 0x1F43B675, 0x1254C367, 0x7373, 0x67C8, 0xA0}


def _vint(data, i, keep_marker):
    first = data[i]
    width = 1
    while width <= 8 and not first & (0x80 >> (width - 1)):
        width += 1
    assert width <= 8, f"invalid EBML length byte {first:#x} at offset {i}"
    raw = int.from_bytes(data[i:i + width], "big")
    if keep_marker:
        return raw, i + width
    value = raw & ((1 << (7 * width)) - 1)
    return (None if value == (1 << (7 * width)) - 1 else value), i + width


def _read_chunks(ctx, kv, arn, selector, want):
    """GetMedia with ``selector``, re-read until ``want`` chunks arrive: {number, token, frames}."""
    media = ctx.client("kinesis-video-media",
                       endpoint_url=ctx.endpoint_url(_endpoint(kv, arn, "GET_MEDIA")),
                       config=_READ_CONFIG)
    chunks = []
    for _ in range(5):  # a just-persisted fragment may take a moment to become readable
        chunks = _parse(media.get_media(StreamARN=arn, StartSelector=selector))
        if len(chunks) >= want:
            break
        time.sleep(2)
    return chunks


def _parse(response):
    body = response["Payload"]
    try:
        data = body.read()
    finally:
        body.close()
    chunks, name, i = [], None, 0
    while i < len(data):
        eid, i = _vint(data, i, True)
        size, i = _vint(data, i, False)
        if eid in _DESCEND:
            continue
        assert size is not None and i + size <= len(data), (
            f"element {eid:#x} at offset {i} overruns the {len(data)}-byte payload"
        )
        value, i = data[i:i + size], i + size
        if eid == 0x45A3:
            name = value.decode()
        elif eid == 0x4487 and name == _FRAGMENT_TAG:
            chunks.append({"number": value.decode(), "token": None, "frames": []})
        elif eid == 0x4487 and name == _TOKEN_TAG:
            assert chunks, "a continuation token arrived before any fragment number tag"
            chunks[-1]["token"] = value.decode()
        elif eid == 0xA3:
            assert chunks, "a frame arrived before any fragment number tag"
            chunks[-1]["frames"].append(value[4:])
    return chunks


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
