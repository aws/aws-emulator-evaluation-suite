"""get-images-reports-no-media-past-the-last-fragment."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-images-reports-no-media-past-the-last-fragment"
GROUP = "media-data-plane"
SERVICES = ["kinesis-video-archived-media"]

# An 80x48 H.264 constrained-baseline parameter set and one IDR slice, produced by an encoder.
_SPS = bytes.fromhex("6742c00adc57b011000003000100000300020f122780")
_PPS = bytes.fromhex("68ce0f2c80")
_IDR = bytes.fromhex("65888404bc4628000a28c7000128c8e0002467272727275d75d75d75d75d78")
_IDR_NEXT = bytes.fromhex("658882017f118a0002fbf1c0004e7a38000990c9c9c9c9d75d75d75d75d75e")


@tags(
    "axis:happy-path", "cap:c2", "concern:data-plane",
    "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """GetImages over a window that outlasts the ingested media returns a decodable 80x48 JPEG
    for each sampled timestamp the fragments cover and marks each later timestamp with the
    NO_MEDIA error and no image content.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_GetImages.html
    """
    kv = ctx.client("kinesisvideo")
    name = _stream(ctx, kv, "sim2real-kvam-images-", 1)
    started = float(int(time.time()))
    _ingest(ctx, kv, name, _matroska([_IDR, _IDR_NEXT]), started, want=2)
    _await_listed(ctx, kv, name, started, 2)

    reader = _reader(ctx, kv, name, "GET_IMAGES")
    images, token = [], None
    while True:
        extra = {"NextToken": token} if token else {}
        page = reader.get_images(
            StreamName=name, ImageSelectorType="PRODUCER_TIMESTAMP", StartTimestamp=started,
            EndTimestamp=started + 10, SamplingInterval=1000, Format="JPEG", **extra,
        )
        images += page["Images"]
        token = page.get("NextToken")
        if not token:
            break
    assert images, "GetImages returned no entries for a window holding two fragments"
    offsets = [(i["TimeStamp"].timestamp() - started, i) for i in images]
    covered = [(off, i) for off, i in offsets if off < 2]
    for start in (0, 1):
        assert sum(1 for off, _i in covered if abs(off - start) < 0.001) == 1, (
            f"expected one entry at the start of the fragment at +{start}s, got offsets "
            f"{[off for off, _i in covered]!r}"
        )
    for off, image in covered:
        assert "Error" not in image and "ImageContent" in image, (
            f"the entry at +{off:.3f}s inside the fragments carries no image: {image!r}"
        )
        assert _jpeg_size(base64.b64decode(image["ImageContent"])) == (80, 48), (
            f"the image at +{off:.3f}s is not an 80x48 JPEG"
        )
    late = [(off, i.get("Error"), "ImageContent" in i) for off, i in offsets if off >= 2]
    assert late and all(err == "NO_MEDIA" and not has for _off, err, has in late), (
        f"every timestamp past the last fragment must carry NO_MEDIA and no content: {late!r}"
    )
    assert any(abs(off - 8) < 0.001 for off, _err, _has in late), (
        f"the last sampled timestamp is missing rather than reported NO_MEDIA: {late!r}"
    )


def _jpeg_size(data):
    """(width, height) from a baseline or progressive JPEG's start-of-frame segment."""
    assert data[:2] == b"\xff\xd8", f"image content is not a JPEG: starts {data[:4]!r}"
    at = 2
    while at + 4 <= len(data):
        marker, length = data[at + 1], int.from_bytes(data[at + 2:at + 4], "big")
        if marker in (0xC0, 0xC1, 0xC2):
            return int.from_bytes(data[at + 7:at + 9], "big"), int.from_bytes(data[at + 5:at + 7], "big")
        at += 2 + length
    raise AssertionError("JPEG has no start-of-frame segment")


def _stream(ctx, kv, prefix, hours):
    """A stream of this check's own, ACTIVE, deleted in cleanup."""
    name = ctx.unique_name(prefix)
    arn = kv.create_stream(
        StreamName=name, DataRetentionInHours=hours, MediaType="video/h264",
        Tags={"sim2real": CHECK},
    )["StreamARN"]
    ctx.on_cleanup(_teardown(lambda: kv.delete_stream(StreamARN=arn), "ResourceNotFoundException"))
    _until_active(kv, name)
    return name


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise
    return run_undo


def _until_active(kv, name, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    while True:
        status = kv.describe_stream(StreamName=name)["StreamInfo"]["Status"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stream stayed {status!r} past {budget_s}s")
        time.sleep(2)


def _reader(ctx, kv, name, api):
    published = kv.get_data_endpoint(StreamName=name, APIName=api)["DataEndpoint"]
    return ctx.client("kinesis-video-archived-media", endpoint_url=ctx.endpoint_url(published))


def _await_listed(ctx, kv, name, started, want, budget_s=60.0):
    reader = _reader(ctx, kv, name, "LIST_FRAGMENTS")
    selector = {
        "FragmentSelectorType": "PRODUCER_TIMESTAMP",
        "TimestampRange": {"StartTimestamp": started - 30, "EndTimestamp": started + 300},
    }
    deadline = time.monotonic() + budget_s
    while True:
        found, token = [], None
        while True:
            extra = {"NextToken": token} if token else {}
            page = reader.list_fragments(StreamName=name, FragmentSelector=selector, **extra)
            found += page["Fragments"]
            token = page.get("NextToken")
            if not token:
                break
        if len(found) >= want:
            return sorted(found, key=lambda f: f["ProducerTimestamp"])
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(found)} of {want} fragments listed after {budget_s}s")
        time.sleep(2)


# Matroska: one Cluster per frame, so each frame becomes its own fragment.


def _size(n):
    width = 1
    while n >= (1 << (7 * width)) - 1:
        width += 1
    return ((1 << (7 * width)) | n).to_bytes(width, "big")


def _elem(tag, body):
    return bytes.fromhex(tag) + _size(len(body)) + body


def _num(value):
    return value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")


def _avc_config():
    """The AVCDecoderConfigurationRecord built from the SPS and PPS."""
    return (
        bytes([1, _SPS[1], _SPS[2], _SPS[3], 0xFF, 0xE1]) + len(_SPS).to_bytes(2, "big") + _SPS
        + b"\x01" + len(_PPS).to_bytes(2, "big") + _PPS
    )


def _matroska(frames):
    header = _elem("1a45dfa3", b"".join([
        _elem("4286", _num(1)), _elem("42f7", _num(1)), _elem("42f2", _num(4)),
        _elem("42f3", _num(8)), _elem("4282", b"matroska"), _elem("4287", _num(2)),
        _elem("4285", _num(2)),
    ]))
    info = _elem("1549a966", _elem("2ad7b1", _num(1_000_000)) + _elem("4d80", b"kvs-check")
                 + _elem("5741", b"kvs-check"))
    video = _elem("e0", _elem("b0", _num(80)) + _elem("ba", _num(48)))
    track = _elem("ae", _elem("d7", _num(1)) + _elem("73c5", _num(1)) + _elem("83", _num(1))
                  + _elem("86", b"V_MPEG4/ISO/AVC") + _elem("63a2", _avc_config()) + video)
    clusters = b""
    for index, frame in enumerate(frames):
        block = b"\x81\x00\x00\x80" + len(frame).to_bytes(4, "big") + frame
        clusters += _elem("1f43b675", _elem("e7", _num(index * 1000)) + _elem("a3", block))
    unknown_size = bytes.fromhex("01ffffffffffffff")
    return header + bytes.fromhex("18538067") + unknown_size + info + _elem("1654ae6b", track) + clusters


def _ingest(ctx, kv, name, body, started, want, budget_s=60.0):
    """PutMedia over signed HTTP (no SDK sends it); returns the PERSISTED fragment numbers."""
    published = kv.get_data_endpoint(StreamName=name, APIName="PUT_MEDIA")["DataEndpoint"]
    url = ctx.endpoint_url(published).rstrip("/") + "/putMedia"
    request = AWSRequest(method="POST", url=url, data=body, headers={
        "x-amzn-stream-name": name,
        "x-amzn-fragment-timecode-type": "RELATIVE",
        "x-amzn-producer-start-timestamp": f"{started:.3f}",
        "x-amz-content-sha256": hashlib.sha256(body).hexdigest(),
        "Content-Type": "application/octet-stream",
    })
    signing = kv._request_signer._credentials.get_frozen_credentials()
    SigV4Auth(signing, "kinesisvideo", ctx.region).add_auth(request)
    events, text = [], ""
    with requests.post(url, data=body, headers=dict(request.headers), stream=True,
                       verify=ctx.http_verify, timeout=(15, 20)) as response:
        assert response.status_code == 200, (
            f"PutMedia answered HTTP {response.status_code!r}: {response.text[:300]!r}"
        )
        deadline = time.monotonic() + budget_s
        for chunk in response.iter_content(chunk_size=None):
            text += chunk.decode("utf-8", "replace")
            events = [json.loads(raw) for raw in re.findall(r"\{[^{}]*\}", text)]
            failed = [e for e in events if e.get("EventType") == "ERROR"]
            assert not failed, f"PutMedia acknowledged an error: {failed!r}"
            done = [e["FragmentNumber"] for e in events if e.get("EventType") == "PERSISTED"]
            if len(done) >= want or time.monotonic() > deadline:
                break
    done = [e["FragmentNumber"] for e in events if e.get("EventType") == "PERSISTED"]
    assert len(done) == want, f"expected {want} PERSISTED acknowledgements, got {events!r}"
    return done


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
