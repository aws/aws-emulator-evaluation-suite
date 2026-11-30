"""list-fragments-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
import socket
import time
import urllib.parse

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-fragments-unissued-next-token-rejected"
GROUP = "media-data-plane"
SERVICES = ["kinesis-video-archived-media"]

# One ingested second per value: one Matroska cluster, so one fragment, of uniformly grey frames.
_LUMAS = [60, 100, 140, 180]
_FRAMES_PER_SECOND = 5
_MB_COLS, _MB_ROWS = 2, 2  # a 32x32 picture: four 16x16 macroblocks
# Well-formed for the NextToken pattern, but never handed out by the service.
_UNISSUED_TOKEN = base64.b64encode(b"sim2real: a page cursor nobody issued").decode()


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
    connection_class = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
    conn = connection_class(target.netloc, timeout=20)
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
    assert all(isinstance(n, str) and re.fullmatch(r"[0-9]{1,128}", n) for n in persisted), (
        f"PERSISTED fragment numbers must be decimal strings of 1 to 128 digits, got {persisted!r}"
    )
    assert all(int(a) < int(b) for a, b in zip(persisted, persisted[1:])), (
        f"fragments acknowledged in ingest order must carry distinct, increasing numbers, got {persisted!r}"
    )
    return persisted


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

def _fragment_request(name, start, end, **extra):
    return {
        "StreamName": name,
        "FragmentSelector": {
            "FragmentSelectorType": "PRODUCER_TIMESTAMP",
            "TimestampRange": {"StartTimestamp": start, "EndTimestamp": end},
        },
        **extra,
    }


def _fragments_ready(media, request, want):
    """One unpaged ListFragments, repeated until it lists every fragment in `want`."""
    deadline = time.monotonic() + 60
    while True:
        listed = {f["FragmentNumber"] for f in media.list_fragments(**request)["Fragments"]}
        if listed >= set(want):
            return listed
        assert time.monotonic() < deadline, (
            f"ListFragments listed {sorted(listed)!r}, never all PERSISTED {sorted(want)!r}"
        )
        time.sleep(1)

def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """ListFragments refuses a well-formed NextToken it never issued, while the token it issued for
    the same selector resumes on fragments the first page did not list.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_ListFragments.html
    """
    kv = ctx.client("kinesisvideo")
    name = _active_stream(ctx, kv)
    producer_start, persisted = _ingest_seconds(ctx, kv, name, _LUMAS)
    media = _reader(ctx, kv, name, "LIST_FRAGMENTS")

    start, end = producer_start - 1, producer_start + len(_LUMAS) + 1
    _fragments_ready(media, _fragment_request(name, start, end), persisted)
    first = media.list_fragments(**_fragment_request(name, start, end, MaxResults=2))
    first_listed = {f["FragmentNumber"] for f in first["Fragments"]}
    assert len(first_listed) == 2 and first_listed <= set(persisted), (
        f"first page must list two of the PERSISTED fragments, got {sorted(first_listed)!r}"
    )
    issued = first.get("NextToken")
    assert issued, f"a truncated first page must carry a NextToken, got {first!r}"

    got = _refusal(lambda: media.list_fragments(
        **_fragment_request(name, start, end, MaxResults=2, NextToken=_UNISSUED_TOKEN)
    ))
    assert got == ("InvalidArgumentException", "The pagination token is not valid."), f"unissued NextToken answered {got!r}"

    # Follow the issued token to the last page; together the pages must cover every fragment once.
    pages, token = [sorted(first_listed)], issued
    while token:
        assert len(pages) <= len(_LUMAS), f"paging did not end after {len(pages)} pages: {pages!r}"
        page = media.list_fragments(**_fragment_request(name, start, end, MaxResults=2, NextToken=token))
        pages.append(sorted(f["FragmentNumber"] for f in page["Fragments"]))
        token = page.get("NextToken")
    listed = [n for p in pages for n in p]
    assert len(pages[1]) == 2 and not set(pages[1]) & first_listed, (
        f"the issued token must resume on two fragments the first page did not list, got pages {pages!r}"
    )
    assert len(listed) == len(set(listed)) and set(listed) == set(persisted), (
        f"pages {pages!r} must list each PERSISTED fragment {sorted(persisted)!r} exactly once"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
