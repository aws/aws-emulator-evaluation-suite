"""get-images-zero-retention-stream-rejected."""
from __future__ import annotations

import base64
import http.client
import json
import time
import urllib.parse

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-images-zero-retention-stream-rejected"
GROUP = "overly-permissive"
SERVICES = ["kinesis-video-archived-media"]

# One 96x64 H.264 constrained-baseline access unit: sequence and picture parameter sets, IDR slice.
SEQ_PARAMS = bytes.fromhex("6742c00adc626c0440000003004000000ca3c489e0")
PIC_PARAMS = bytes.fromhex("68ce0f2c80")
IDR_SLICE = bytes.fromhex(
    "65888404bc462800097dc7000138c8e00023f727272727275d75d75d75d75d75d75d75d75d78"
)
NO_RETENTION = ("NoDataRetentionException", "The stream data retention is set to 0 hours.")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetImages refuses a stream that retains no data with NoDataRetentionException even after it
    received a frame, while a retaining twin given the same frame returns one JPEG at its 96x64 size.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_GetImages.html
    """
    kv = ctx.client("kinesisvideo")
    record = _avc_record(SEQ_PARAMS, PIC_PARAMS)

    kept = _new_stream(ctx, kv, "sim2real-imgret-kept-", 1)
    kept_t0 = _push_frame(ctx, kv, kept, record, "PERSISTED")
    kept_frags = _fragments_after(ctx, kv, kept, kept_t0)
    assert len(kept_frags) == 1, f"retaining stream: expected 1 archived fragment, got {kept_frags!r}"
    images = _images(ctx, kv, kept, kept_t0)
    rendered = [base64.b64decode(img["ImageContent"]) for img in images if img.get("ImageContent")]
    assert len(rendered) == 1, f"retaining stream: expected exactly 1 rendered image, got {images!r}"
    assert rendered[0][:3] == b"\xff\xd8\xff", f"image is not a JPEG: {rendered[0][:8]!r}"
    assert _jpeg_size(rendered[0]) == (96, 64), (
        f"JPEG must keep the frame's 96x64 size, got {_jpeg_size(rendered[0])!r}"
    )

    dropped = _new_stream(ctx, kv, "sim2real-imgret-none-", 0)
    dropped_t0 = _push_frame(ctx, kv, dropped, record, "RECEIVED")
    refused = _refusal(lambda: _images(ctx, kv, dropped, dropped_t0))
    assert refused == NO_RETENTION, f"GetImages at retention 0: expected {NO_RETENTION!r}, got {refused!r}"


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("GetImages returned images where a refusal was expected")


def _new_stream(ctx, kv, prefix, retention_hours):
    name = ctx.unique_name(prefix)
    arn = kv.create_stream(
        StreamName=name, MediaType="video/h264", DataRetentionInHours=retention_hours, Tags={"sim2real": CHECK}
    )["StreamARN"]
    ctx.on_cleanup(_teardown(lambda a=arn: kv.delete_stream(StreamARN=a), "ResourceNotFoundException"))
    for _ in range(25):
        status = kv.describe_stream(StreamARN=arn)["StreamInfo"]["Status"]
        if status == "ACTIVE":
            return name
        time.sleep(2)
    raise AssertionError(f"stream did not become ACTIVE; last status {status!r}")


def _media_client(ctx, kv, name, api):
    url = kv.get_data_endpoint(StreamName=name, APIName=api)["DataEndpoint"]
    return ctx.client("kinesis-video-archived-media", endpoint_url=ctx.endpoint_url(url))


def _images(ctx, kv, name, t0):
    reader = _media_client(ctx, kv, name, "GET_IMAGES")
    return reader.get_images(
        StreamName=name,
        ImageSelectorType="PRODUCER_TIMESTAMP",
        StartTimestamp=t0,
        EndTimestamp=t0 + 1,
        SamplingInterval=2000,
        Format="JPEG",
    )["Images"]


def _jpeg_size(data):
    """(width, height) from a baseline or progressive JPEG start-of-frame segment."""
    pos = 2
    while pos + 9 < len(data):
        marker, length = data[pos + 1], int.from_bytes(data[pos + 2:pos + 4], "big")
        if marker in (0xC0, 0xC1, 0xC2):
            return int.from_bytes(data[pos + 7:pos + 9], "big"), int.from_bytes(data[pos + 5:pos + 7], "big")
        pos += 2 + length
    return None


def _fragments_after(ctx, kv, name, t0):
    """Fragments with a producer timestamp in the clip window, polled until one is listed."""
    reader = _media_client(ctx, kv, name, "LIST_FRAGMENTS")
    selector = {
        "FragmentSelectorType": "PRODUCER_TIMESTAMP",
        "TimestampRange": {"StartTimestamp": t0 - 5, "EndTimestamp": t0 + 120},
    }
    found = []
    for _ in range(25):
        found = []
        for page in reader.get_paginator("list_fragments").paginate(
            StreamName=name, FragmentSelector=selector
        ):
            found.extend(page.get("Fragments", []))
        if found:
            return found
        time.sleep(2)
    return found


# --- Matroska: one EBML header, one unknown-size segment, one track, one cluster ---------------

def _size(n):
    width = 1
    while n >= (1 << (7 * width)) - 1:
        width += 1
    return ((1 << (7 * width)) | n).to_bytes(width, "big")


def _num(value):
    return value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")


def _elem(ident, content):
    return bytes.fromhex(ident) + _size(len(content)) + content


def _avc_record(sps, pps):
    return (
        bytes([1]) + sps[1:4] + b"\xff"
        + b"\xe1" + len(sps).to_bytes(2, "big") + sps
        + b"\x01" + len(pps).to_bytes(2, "big") + pps
    )


def _matroska(codec_private, cluster_ms):
    ebml = _elem("1a45dfa3", _elem("4286", _num(1)) + _elem("42f7", _num(1))
                 + _elem("42f2", _num(4)) + _elem("42f3", _num(8))
                 + _elem("4282", b"matroska") + _elem("4287", _num(4)) + _elem("4285", _num(2)))
    info = _elem("1549a966", _elem("2ad7b1", _num(1_000_000)) + _elem("4d80", b"frame-writer")
                 + _elem("5741", b"frame-writer"))
    track = (_elem("d7", _num(1)) + _elem("73c5", _num(7)) + _elem("83", _num(1))
             + _elem("86", b"V_MPEG4/ISO/AVC") + _elem("63a2", codec_private)
             + _elem("e0", _elem("b0", _num(96)) + _elem("ba", _num(64))))
    tracks = _elem("1654ae6b", _elem("ae", track))
    sample = len(IDR_SLICE).to_bytes(4, "big") + IDR_SLICE
    block = b"\x81" + b"\x00\x00" + b"\x80" + sample
    cluster = _elem("1f43b675", _elem("e7", _num(cluster_ms)) + _elem("a3", block))
    return ebml + bytes.fromhex("1853806701ffffffffffffff") + info + tracks + cluster


# --- PutMedia over a signed HTTP POST: the SDKs expose no PutMedia call -------------------------

def _push_frame(ctx, kv, name, codec_private, until):
    """Ingest one keyframe at the current time and read acks until ``until``; returns its producer
    time in epoch seconds."""
    t0 = round(time.time(), 3)
    url = urllib.parse.urlsplit(
        ctx.endpoint_url(kv.get_data_endpoint(StreamName=name, APIName="PUT_MEDIA")["DataEndpoint"])
    )
    body = _matroska(codec_private, int(t0 * 1000))
    req = AWSRequest(
        method="POST",
        url=f"{url.scheme}://{url.netloc}/putMedia",
        data=body,
        headers={
            "x-amzn-stream-name": name,
            "x-amzn-fragment-timecode-type": "ABSOLUTE",
            "x-amzn-producer-start-timestamp": f"{t0:.3f}",
            "Content-Type": "application/octet-stream",
            "x-amz-content-sha256": "UNSIGNED-PAYLOAD",
        },
    )
    # The media endpoint verifies the signature over an unsigned payload, not over the body hash.
    req.context["payload_signing_enabled"] = False
    creds = kv._request_signer._credentials.get_frozen_credentials()
    SigV4Auth(creds, "kinesisvideo", ctx.region).add_auth(req)
    conn_cls = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(url.netloc, timeout=30)
    events = []
    try:
        conn.request("POST", "/putMedia", body=body, headers=dict(req.headers.items()))
        resp = conn.getresponse()
        assert resp.status == 200, f"PutMedia answered HTTP {resp.status}: {resp.read(300)!r}"
        pending = b""
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and until not in events:
            chunk = resp.read1(4096)
            if not chunk:
                break
            pending += chunk
            *lines, pending = pending.split(b"\n")
            for line in filter(None, (raw.strip() for raw in lines)):
                ack = json.loads(line)
                events.append(ack.get("EventType"))
                assert ack.get("EventType") != "ERROR", f"PutMedia acknowledged an error: {ack!r}"
    finally:
        conn.close()
    assert until in events, f"PutMedia never acknowledged {until}; acks {events!r}"
    return t0


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
