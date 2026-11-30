"""get-images-reports-no-media-beside-extracted-images."""
from __future__ import annotations

import base64
import http.client
import json
import re
import socket
import ssl
import struct
import time
import urllib.parse
import zlib

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-images-reports-no-media-beside-extracted-images"
GROUP = "images"
SERVICES = ["kinesis-video-archived-media"]

# 32x32 baseline H.264: one sequence and picture parameter set, two flat-colour IDR pictures.
SPS = bytes.fromhex("6742c00adc96c044000003000400000300083c489e")
PPS = bytes.fromhex("68ce0f2c80")
IDR_BLUE = bytes.fromhex("65888404bc462800097dc7000138c8e00023f7275d78")
IDR_ORANGE = bytes.fromhex("65888404bc462800081ac7000128d8e0002689275d78")
BLUE = (0x33, 0x66, 0xCC)
ORANGE = (0xCC, 0x66, 0x33)
SIDE_PX = 32
COLOUR_TOLERANCE = 24


@tags(
    "axis:happy-path", "cap:c2", "cap:c6", "concern:data-plane", "concern:negative-classes",
    "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """GetImages answers one entry per sampling instant: each instant inside an ingested fragment
    carries that fragment's picture, and each instant with no media beside them carries NO_MEDIA.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_GetImages.html
    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_Image.html
    """
    kv = ctx.client("kinesisvideo")
    stream = _new_stream(ctx, kv)
    origin = float(int(time.time()) - 30)
    pictures = {0: (IDR_BLUE, BLUE), 1: (IDR_ORANGE, ORANGE), 6: (IDR_BLUE, BLUE),
                7: (IDR_ORANGE, ORANGE)}
    acks = _put_media(ctx, kv, stream, origin,
                      [(second * 1000, nal) for second, (nal, _) in sorted(pictures.items())])
    assert acks.count("PERSISTED") == len(pictures), (
        f"PutMedia must persist {len(pictures)} fragments, acknowledged {acks!r}"
    )
    _wait_for_fragments(ctx, kv, stream, origin, len(pictures))

    images = _archived_client(ctx, kv, stream, "GET_IMAGES")
    answer = images.get_images(
        StreamName=stream, ImageSelectorType="PRODUCER_TIMESTAMP", StartTimestamp=origin,
        EndTimestamp=origin + 8, SamplingInterval=1000, Format="PNG", MaxResults=25,
    )
    entries = answer["Images"]
    offsets = [round(e["TimeStamp"].timestamp() - origin, 3) for e in entries]
    assert offsets == [float(s) for s in range(9)], (
        f"expected one entry per second from 0 to 8 s, got offsets {offsets!r}"
    )
    assert "NextToken" not in answer, (
        f"nine entries fit one page of 25, yet a NextToken came back: {sorted(answer)!r}"
    )

    for second, entry in enumerate(entries):
        if second in pictures:
            assert "Error" not in entry, (
                f"entry at {second} s lies inside an ingested fragment, got Error "
                f"{entry.get('Error')!r}"
            )
            width, height, mean = _png_mean_rgb(base64.b64decode(entry["ImageContent"]))
            assert (width, height) == (SIDE_PX, SIDE_PX), (
                f"entry at {second} s must keep the ingested {SIDE_PX}x{SIDE_PX} size, "
                f"got {width}x{height}"
            )
            expected = pictures[second][1]
            assert all(abs(m - e) <= COLOUR_TOLERANCE for m, e in zip(mean, expected)), (
                f"entry at {second} s must show the picture ingested there, mean RGB "
                f"{expected!r}, got {mean!r}"
            )
        else:
            assert entry.get("Error") == "NO_MEDIA", (
                f"entry at {second} s has no media, expected Error 'NO_MEDIA', got {entry!r}"
            )
            assert "ImageContent" not in entry, (
                f"refused entry at {second} s must carry no ImageContent, got keys {sorted(entry)!r}"
            )


def _png_mean_rgb(png):
    """Width, height and mean (R, G, B) of an 8-bit PNG, decoded with zlib alone."""
    assert png[:8] == b"\x89PNG\r\n\x1a\n", f"ImageContent is not a PNG: {png[:8]!r}"
    pos, idat, header = 8, b"", None
    while pos < len(png):
        (length,) = struct.unpack(">I", png[pos:pos + 4])
        kind, body = png[pos + 4:pos + 8], png[pos + 8:pos + 8 + length]
        if kind == b"IHDR":
            header = struct.unpack(">IIBBBBB", body)
        elif kind == b"IDAT":
            idat += body
        pos += 12 + length
    assert header is not None, "PNG has no IHDR chunk"
    width, height, depth, colour = header[:4]
    channels = {0: 1, 2: 3, 4: 2, 6: 4}.get(colour)
    assert depth == 8 and channels, f"unexpected PNG bit depth {depth} / colour type {colour}"
    raw, stride = zlib.decompress(idat), width * channels
    rows, previous = [], bytearray(stride)
    for y in range(height):
        kind = raw[y * (stride + 1)]
        line = bytearray(raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)])
        for x in range(stride):
            left = line[x - channels] if x >= channels else 0
            up = previous[x]
            corner = previous[x - channels] if x >= channels else 0
            if kind == 1:
                line[x] = (line[x] + left) & 0xFF
            elif kind == 2:
                line[x] = (line[x] + up) & 0xFF
            elif kind == 3:
                line[x] = (line[x] + (left + up) // 2) & 0xFF
            elif kind == 4:
                guess = left + up - corner
                pick = min((abs(guess - left), 0, left), (abs(guess - up), 1, up),
                           (abs(guess - corner), 2, corner))[2]
                line[x] = (line[x] + pick) & 0xFF
        rows.append(line)
        previous = line
    totals = [0, 0, 0]
    for line in rows:
        for x in range(0, stride, channels):
            rgb = line[x:x + 3] if channels >= 3 else [line[x]] * 3
            for i in range(3):
                totals[i] += rgb[i]
    count = width * height
    return width, height, tuple(round(t / count) for t in totals)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_stream(ctx, kv):
    name = ctx.unique_name("sim2real-kvimg-")
    arn = kv.create_stream(
        StreamName=name, DataRetentionInHours=1, MediaType="video/h264", Tags={"sim2real": CHECK},
    )["StreamARN"]
    assert re.fullmatch(
        rf"arn:aws:kinesisvideo:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(name)}/\d+",
        arn,
    ), f"CreateStream must answer the ARN of stream {name!r}, got {arn!r}"
    ctx.on_cleanup(_teardown(lambda a=arn: kv.delete_stream(StreamARN=a),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + min(90.0, ctx.time_left() / 3)
    while True:
        status = kv.describe_stream(StreamName=name)["StreamInfo"]["Status"]
        if status == "ACTIVE":
            return name
        if time.monotonic() > deadline:
            break
        time.sleep(2)
    raise AssertionError(f"stream did not become ACTIVE, last status {status!r}")


def _data_endpoint(kv, stream, api):
    endpoint = kv.get_data_endpoint(StreamName=stream, APIName=api)["DataEndpoint"]
    parsed = urllib.parse.urlparse(endpoint)
    assert parsed.scheme in ("http", "https") and parsed.netloc, (
        f"GetDataEndpoint for {api} must answer an absolute URL, got {endpoint!r}"
    )
    return endpoint


def _archived_client(ctx, kv, stream, api):
    return ctx.client("kinesis-video-archived-media",
                      endpoint_url=ctx.endpoint_url(_data_endpoint(kv, stream, api)))


def _wait_for_fragments(ctx, kv, stream, origin, count):
    """Poll ListFragments until the ingested fragments are indexed."""
    reader = _archived_client(ctx, kv, stream, "LIST_FRAGMENTS")
    window = {"FragmentSelectorType": "PRODUCER_TIMESTAMP",
              "TimestampRange": {"StartTimestamp": origin - 5, "EndTimestamp": origin + 60}}
    deadline = time.monotonic() + min(60.0, ctx.time_left() / 3)
    while True:
        found = reader.list_fragments(StreamName=stream, FragmentSelector=window)["Fragments"]
        if len(found) >= count:
            return
        if time.monotonic() > deadline:
            break
        time.sleep(2)
    raise AssertionError(f"expected {count} indexed fragments, ListFragments shows {len(found)}")


def _ebml(element_id, body):
    return element_id + _ebml_size(len(body)) + body


def _ebml_size(n):
    for width in range(1, 9):
        if n < (1 << (7 * width)) - 1:
            return (n | (1 << (7 * width))).to_bytes(width, "big")
    raise AssertionError(f"EBML size {n} too large")


def _uint(n):
    return n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


def _matroska(clusters):
    """Matroska with an H.264 track 1 and one Cluster, which KVS stores as one fragment, per picture."""
    avc_config = (bytes([1, SPS[1], SPS[2], SPS[3], 0xFF, 0xE1]) + len(SPS).to_bytes(2, "big")
                  + SPS + b"\x01" + len(PPS).to_bytes(2, "big") + PPS)
    head = _ebml(b"\x1a\x45\xdf\xa3", _ebml(b"\x42\x82", b"matroska")
                 + _ebml(b"\x42\x87", _uint(2)) + _ebml(b"\x42\x85", _uint(2)))
    info = _ebml(b"\x15\x49\xa9\x66", _ebml(b"\x2a\xd7\xb1", _uint(1_000_000)))
    video = _ebml(b"\xe0", _ebml(b"\xb0", _uint(SIDE_PX)) + _ebml(b"\xba", _uint(SIDE_PX)))
    track = _ebml(b"\xae", _ebml(b"\xd7", _uint(1)) + _ebml(b"\x73\xc5", _uint(1))
                  + _ebml(b"\x83", _uint(1)) + _ebml(b"\x86", b"V_MPEG4/ISO/AVC")
                  + _ebml(b"\x63\xa2", avc_config) + video)
    # Segment of unknown size, so clusters can follow without a length to precompute.
    out = head + b"\x18\x53\x80\x67\x01\xff\xff\xff\xff\xff\xff\xff" + info
    out += _ebml(b"\x16\x54\xae\x6b", track)
    for timecode_ms, nal in clusters:
        simple_block = b"\x81\x00\x00\x80" + len(nal).to_bytes(4, "big") + nal
        out += _ebml(b"\x1f\x43\xb6\x75",
                     _ebml(b"\xe7", _uint(timecode_ms)) + _ebml(b"\xa3", simple_block))
    return out


def _tls(ctx):
    """The TLS context ctx.http_verify asks for."""
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _put_media(ctx, kv, stream, origin, clusters):
    """Send PutMedia, which no SDK models, as SigV4-signed HTTP and return its ack event types."""
    target = urllib.parse.urlparse(ctx.endpoint_url(_data_endpoint(kv, stream, "PUT_MEDIA")))
    body = _matroska(clusters)
    request = AWSRequest(
        method="POST", url=f"{target.scheme}://{target.netloc}/putMedia", data=body,
        headers={
            "x-amzn-stream-name": stream,
            "x-amzn-fragment-timecode-type": "RELATIVE",
            "x-amzn-producer-start-timestamp": f"{origin:.3f}",
            "x-amz-content-sha256": "UNSIGNED-PAYLOAD",
        },
    )

    class _UnsignedBody(SigV4Auth):
        def payload(self, request):
            return "UNSIGNED-PAYLOAD"

    keys = kv._request_signer._credentials.get_frozen_credentials()
    _UnsignedBody(keys, "kinesisvideo", ctx.region).add_auth(request)
    if target.scheme == "https":
        connection = http.client.HTTPSConnection(target.netloc, timeout=20, context=_tls(ctx))
    else:
        connection = http.client.HTTPConnection(target.netloc, timeout=20)
    kinds, pending = [], ""
    try:
        connection.request("POST", "/putMedia", body=body, headers=dict(request.headers.items()))
        response = connection.getresponse()
        assert response.status == 200, f"PutMedia answered HTTP {response.status}"
        decoder = json.JSONDecoder()
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline and kinds.count("PERSISTED") < len(clusters):
            try:
                chunk = response.read1(1024)
            except (socket.timeout, TimeoutError):
                break
            if not chunk:
                break
            pending += chunk.decode("utf-8", "replace")
            while pending.strip():
                try:
                    event, used = decoder.raw_decode(pending.lstrip())
                except ValueError:
                    break
                kinds.append(event.get("EventType"))
                pending = pending.lstrip()[used:]
            if "ERROR" in kinds:
                break
        return kinds
    finally:
        connection.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
