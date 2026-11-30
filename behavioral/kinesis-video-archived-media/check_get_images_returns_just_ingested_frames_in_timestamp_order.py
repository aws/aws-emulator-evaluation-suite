"""get-images-returns-just-ingested-frames-in-timestamp-order."""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import socket
import ssl
import time
import urllib.parse
import zlib

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-images-returns-just-ingested-frames-in-timestamp-order"
GROUP = "media-data-plane"
SERVICES = ["kinesis-video-archived-media"]

# Each ingested second is one Matroska cluster (one fragment) of uniformly grey frames; the grey
# level rises second by second, so an image's brightness names the second it was sampled from.
_LUMAS = [40, 80, 120, 160, 200]
# Expanding video-range luma to a full-range PNG moves a grey by up to 14 here, while a
# neighbouring second's grey lands at least 33 away, so this tolerance names exactly one second.
_GREY_TOLERANCE = 20
_FRAMES_PER_SECOND = 5
_MB_COLS, _MB_ROWS = 2, 2  # a 32x32 picture: four 16x16 macroblocks


# --- a minimal H.264 baseline encoder: IDR pictures made only of I_PCM macroblocks -----------

class _BitWriter:
    def __init__(self):
        self.value, self.length = 0, 0

    def bits(self, value, width):
        self.value = (self.value << width) | value
        self.length += width

    def ue(self, value):
        code = value + 1
        self.bits(0, code.bit_length() - 1)
        self.bits(code, code.bit_length())

    def se(self, value):
        self.ue(2 * value - 1 if value > 0 else -2 * value)

    def pad(self):
        if self.length % 8:
            self.bits(0, 8 - self.length % 8)

    def finish(self):
        self.bits(1, 1)
        self.pad()
        return self.value.to_bytes(self.length // 8, "big")


def _nal_unit(nal_type, rbsp):
    """One NAL unit with emulation-prevention bytes inserted into its payload."""
    out, zeros = bytearray([0x60 | nal_type]), 0
    for byte in rbsp:
        if zeros >= 2 and byte <= 3:
            out.append(3)
            zeros = 0
        out.append(byte)
        zeros = zeros + 1 if byte == 0 else 0
    return bytes(out)


def _sps():
    w = _BitWriter()
    w.bits(66, 8)        # profile_idc: Baseline
    w.bits(0xC0, 8)      # constraint_set0/1
    w.bits(30, 8)        # level_idc 3.0
    w.ue(0)              # seq_parameter_set_id
    w.ue(0)              # log2_max_frame_num_minus4
    w.ue(2)              # pic_order_cnt_type
    w.ue(1)              # max_num_ref_frames
    w.bits(0, 1)         # gaps_in_frame_num_value_allowed_flag
    w.ue(_MB_COLS - 1)
    w.ue(_MB_ROWS - 1)
    w.bits(0b1100, 4)    # frame_mbs_only, direct_8x8_inference, no cropping, no VUI
    return _nal_unit(7, w.finish())


def _pps():
    w = _BitWriter()
    for value in (0, 0):
        w.ue(value)      # pic_parameter_set_id, seq_parameter_set_id
    w.bits(0, 2)         # CAVLC, no field pic order
    for value in (0, 0, 0):
        w.ue(value)      # one slice group, one reference in each list
    w.bits(0, 3)         # no weighted prediction
    for value in (0, 0, 0):
        w.se(value)      # QP, QS and chroma QP offsets
    w.bits(0b100, 3)     # deblocking control present, no constrained intra, no redundant pics
    return _nal_unit(8, w.finish())


def _idr_picture(luma, idr_pic_id):
    w = _BitWriter()
    w.ue(0)              # first_mb_in_slice
    w.ue(7)              # slice_type: I, every slice of the picture
    w.ue(0)              # pic_parameter_set_id
    w.bits(0, 4)         # frame_num
    w.ue(idr_pic_id)
    w.bits(0, 2)         # dec_ref_pic_marking: keep prior pictures, short-term
    w.se(0)              # slice_qp_delta
    w.ue(1)              # deblocking filter off
    for _ in range(_MB_COLS * _MB_ROWS):
        w.ue(25)         # mb_type I_PCM
        w.pad()
        for sample in bytes([luma]) * 256 + bytes([128]) * 128:
            w.bits(sample, 8)
    return _nal_unit(5, w.finish())


# --- Matroska: one Cluster per ingested second ------------------------------------------

def _size(n):
    width = 1
    while n >= (1 << (7 * width)) - 1:
        width += 1
    return ((1 << (7 * width)) | n).to_bytes(width, "big")


def _element(hex_id, payload):
    return bytes.fromhex(hex_id) + _size(len(payload)) + payload


def _number(value):
    return value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")


def _matroska(seconds, sps, pps):
    avcc = (
        bytes([1, sps[1], sps[2], sps[3], 0xFF, 0xE1]) + len(sps).to_bytes(2, "big") + sps
        + b"\x01" + len(pps).to_bytes(2, "big") + pps
    )
    track = _element("AE", b"".join([
        _element("D7", _number(1)),
        _element("73C5", _number(7)),
        _element("83", _number(1)),
        _element("86", b"V_MPEG4/ISO/AVC"),
        _element("63A2", avcc),
        _element("E0", _element("B0", _number(16 * _MB_COLS)) + _element("BA", _number(16 * _MB_ROWS))),
    ]))
    body = _element("1549A966", _element("2AD7B1", _number(1_000_000)) + _element("4D80", b"kvs-check"))
    body += _element("1654AE6B", track)
    step = 1000 // _FRAMES_PER_SECOND
    for second, frames in enumerate(seconds):
        blocks = b"".join(
            _element("A3", b"\x81" + (i * step).to_bytes(2, "big") + b"\x80"
                     + len(frame).to_bytes(4, "big") + frame)
            for i, frame in enumerate(frames)
        )
        body += _element("1F43B675", _element("E7", _number(second * 1000)) + blocks)
    ebml = _element("1A45DFA3", b"".join([
        _element("4286", _number(1)), _element("42F7", _number(1)), _element("42F2", _number(4)),
        _element("42F3", _number(8)), _element("4282", b"matroska"), _element("4287", _number(2)),
        _element("4285", _number(2)),
    ]))
    return ebml + bytes.fromhex("18538067") + b"\x01\xff\xff\xff\xff\xff\xff\xff" + body


# --- ingest --------------------------------------------------------------------------

def _tls(ctx):
    """The TLS context ctx.http_verify asks for."""
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _ingest(ctx, kv, stream_name, mkv, producer_start, fragments):
    """PutMedia over signed HTTP; returns the fragment numbers acknowledged as PERSISTED."""
    target = urllib.parse.urlsplit(
        ctx.endpoint_url(kv.get_data_endpoint(StreamName=stream_name, APIName="PUT_MEDIA")["DataEndpoint"])
    )
    request = AWSRequest(method="POST", url=f"{target.scheme}://{target.netloc}/putMedia", data=mkv, headers={
        "x-amzn-stream-name": stream_name,
        "x-amzn-fragment-timecode-type": "RELATIVE",
        "x-amzn-producer-start-timestamp": f"{producer_start:.3f}",
        "Content-Type": "application/octet-stream",
        "x-amz-content-sha256": hashlib.sha256(mkv).hexdigest(),
    })
    SigV4Auth(kv._request_signer._credentials.get_frozen_credentials(), "kinesisvideo", ctx.region).add_auth(request)
    if target.scheme == "https":
        conn = http.client.HTTPSConnection(target.netloc, timeout=20, context=_tls(ctx))
    else:
        conn = http.client.HTTPConnection(target.netloc, timeout=20)
    persisted, events, pending = [], [], ""
    try:
        conn.request("POST", "/putMedia", body=mkv, headers=dict(request.headers))
        response = conn.getresponse()
        assert response.status == 200, f"PutMedia answered HTTP {response.status}: {response.read(300)!r}"
        decoder = json.JSONDecoder()
        deadline = time.monotonic() + 90
        while len(persisted) < fragments and time.monotonic() < deadline:
            try:
                chunk = response.read1(4096)
            except (socket.timeout, TimeoutError):
                break
            if not chunk:
                break
            pending += chunk.decode()
            while pending.strip():
                try:
                    event, end = decoder.raw_decode(pending.lstrip())
                except ValueError:
                    break
                pending = pending.lstrip()[end:]
                events.append(event.get("EventType"))
                assert event.get("EventType") != "ERROR", f"PutMedia acknowledged an error: {event!r}"
                if event.get("EventType") == "PERSISTED":
                    persisted.append(event["FragmentNumber"])
    finally:
        conn.close()
    assert len(persisted) == fragments, (
        f"expected {fragments} PERSISTED acknowledgements, got {len(persisted)} (events {events!r})"
    )
    return persisted


# --- PNG reading -----------------------------------------------------------------------

def _png_grey(data):
    """(width, height, mean of the first channel) of an 8-bit PNG."""
    assert data[:8] == b"\x89PNG\r\n\x1a\n", f"image is not a PNG: {data[:8]!r}"
    pos, idat, header = 8, b"", None
    while pos < len(data):
        length = int.from_bytes(data[pos:pos + 4], "big")
        kind, chunk = data[pos + 4:pos + 8], data[pos + 8:pos + 8 + length]
        if kind == b"IHDR":
            header = chunk
        elif kind == b"IDAT":
            idat += chunk
        pos += 12 + length
    width, height = int.from_bytes(header[0:4], "big"), int.from_bytes(header[4:8], "big")
    assert header[8] == 8, f"expected 8-bit samples, got bit depth {header[8]!r}"
    channels = {0: 1, 2: 3, 4: 2, 6: 4}[header[9]]
    raw, stride = zlib.decompress(idat), width * channels
    previous, total = bytearray(stride), 0
    for row in range(height):
        start = row * (stride + 1)
        kind, line = raw[start], bytearray(raw[start + 1:start + 1 + stride])
        for i in range(stride):
            left = line[i - channels] if i >= channels else 0
            up = previous[i]
            corner = previous[i - channels] if i >= channels else 0
            if kind == 1:
                line[i] = (line[i] + left) & 0xFF
            elif kind == 2:
                line[i] = (line[i] + up) & 0xFF
            elif kind == 3:
                line[i] = (line[i] + (left + up) // 2) & 0xFF
            elif kind == 4:
                p = left + up - corner
                pa, pb, pc = abs(p - left), abs(p - up), abs(p - corner)
                pred = left if pa <= pb and pa <= pc else (up if pb <= pc else corner)
                line[i] = (line[i] + pred) & 0xFF
        total += sum(line[0::channels])
        previous = line
    return width, height, total / (width * height)


# --- stream and archived-media reads ------------------------------------------------

def _delete_stream(kv, arn):
    try:
        kv.delete_stream(StreamARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _active_stream(ctx, kv):
    name = ctx.unique_name("sim2real-kvpage-")
    arn = kv.create_stream(
        StreamName=name, DataRetentionInHours=1, MediaType="video/h264", Tags={"sim2real": CHECK}
    )["StreamARN"]
    ctx.on_cleanup(lambda: _delete_stream(kv, arn))
    deadline = time.monotonic() + 120
    while kv.describe_stream(StreamARN=arn)["StreamInfo"]["Status"] != "ACTIVE":
        assert time.monotonic() < deadline, f"stream {name} did not become ACTIVE"
        time.sleep(2)
    return name


def _ingest_seconds(ctx, kv, name, lumas):
    """Ingests one second of video per luma value; returns (producer start, PERSISTED fragment numbers)."""
    seconds = [[_idr_picture(luma, i % 2) for i in range(_FRAMES_PER_SECOND)] for luma in lumas]
    producer_start = round(time.time() - 30, 3)
    persisted = _ingest(ctx, kv, name, _matroska(seconds, _sps(), _pps()), producer_start, len(lumas))
    return producer_start, persisted


def _reader(ctx, kv, name, api_name):
    endpoint = kv.get_data_endpoint(StreamName=name, APIName=api_name)["DataEndpoint"]
    return ctx.client("kinesis-video-archived-media", endpoint_url=ctx.endpoint_url(endpoint))

def _image_request(name, start, end, **extra):
    return {
        "StreamName": name, "ImageSelectorType": "PRODUCER_TIMESTAMP", "StartTimestamp": start,
        "EndTimestamp": end, "SamplingInterval": 1000, "Format": "PNG", **extra,
    }


def _images_ready(media, request, want):
    """One unpaged GetImages, repeated until `want` samples all carry image content."""
    deadline = time.monotonic() + 60
    while True:
        try:
            images = media.get_images(**request)["Images"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > deadline:
                raise
            images = []
        if len(images) >= want and all("ImageContent" in i for i in images):
            return images
        assert time.monotonic() < deadline, (
            f"GetImages never served {want} images: {[(i.get('TimeStamp'), i.get('Error')) for i in images]!r}"
        )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetImages over media ingested moments earlier returns one image per sample, in ascending
    timestamp order, each decoding to the frame that was live at its timestamp.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_GetImages.html
    """
    kv = ctx.client("kinesisvideo")
    name = _active_stream(ctx, kv)
    producer_start, _ = _ingest_seconds(ctx, kv, name, _LUMAS)
    media = _reader(ctx, kv, name, "GET_IMAGES")

    start, end = producer_start + 0.5, producer_start + len(_LUMAS) - 0.1
    images = _images_ready(media, _image_request(name, start, end), len(_LUMAS))
    summary = [(i.get("TimeStamp"), i.get("Error"), "ImageContent" in i) for i in images]
    assert len(images) == len(_LUMAS), f"expected {len(_LUMAS)} images, got {summary!r}"
    stamps = [round(i["TimeStamp"].timestamp() * 1000) for i in images]
    sampled_at = [round((start + k) * 1000) for k in range(len(_LUMAS))]
    assert stamps == sampled_at, f"image timestamps (ms) {stamps!r}, expected one per second {sampled_at!r}"
    greys = []
    for image in images:
        width, height, grey = _png_grey(base64.b64decode(image["ImageContent"]))
        assert (width, height) == (16 * _MB_COLS, 16 * _MB_ROWS), (
            f"image is {width}x{height}, expected the ingested {16 * _MB_COLS}x{16 * _MB_ROWS}"
        )
        greys.append(round(grey, 1))
    assert all(abs(g - want) <= _GREY_TOLERANCE for g, want in zip(greys, _LUMAS)), (
        f"each image must decode to the grey ingested in its second {_LUMAS!r}, got {greys!r} at {stamps!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
