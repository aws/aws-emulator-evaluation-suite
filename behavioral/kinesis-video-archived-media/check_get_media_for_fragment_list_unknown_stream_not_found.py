"""get-media-for-fragment-list-unknown-stream-not-found."""
from __future__ import annotations

import hashlib
import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-media-for-fragment-list-unknown-stream-not-found"
GROUP = "media-data-plane"
SERVICES = ["kinesis-video-archived-media"]

# An 80x48 H.264 constrained-baseline parameter set and one IDR slice, produced by an encoder.
_SPS = bytes.fromhex("6742c00adc57b011000003000100000300020f122780")
_PPS = bytes.fromhex("68ce0f2c80")
_IDR = bytes.fromhex("65888404bc4628000a28c7000128c8e0002467272727275d75d75d75d75d78")
_NOT_FOUND = "The requested stream is not found or not active."


@tags(
    "axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
    "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """GetMediaForFragmentList returns the archived Matroska of a fragment that was ingested, and
    refuses the same fragment list addressed to a stream that does not exist, and to the stream
    once it is deleted, with ResourceNotFoundException.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_GetMediaForFragmentList.html
    """
    kv = ctx.client("kinesisvideo")
    name = ctx.unique_name("sim2real-kvam-gmffl-")
    arn = kv.create_stream(
        StreamName=name, DataRetentionInHours=1, MediaType="video/h264",
        Tags={"sim2real": CHECK},
    )["StreamARN"]
    ctx.on_cleanup(_teardown(lambda: kv.delete_stream(StreamARN=arn), "ResourceNotFoundException"))
    _until_active(kv, name)

    started = time.time()
    persisted = _ingest(ctx, kv, name, _matroska([_IDR]), started, want=1)
    assert all(isinstance(n, str) and re.fullmatch(r"[0-9]+", n) for n in persisted), (
        f"PERSISTED fragment numbers are not non-empty digit strings: {persisted!r}"
    )
    numbers = [f["FragmentNumber"] for f in _await_listed(ctx, kv, name, started, 1)]
    assert numbers == persisted, f"listed fragments {numbers!r} differ from persisted {persisted!r}"

    reader = _reader(ctx, kv, name, "GET_MEDIA_FOR_FRAGMENT_LIST")
    answer = reader.get_media_for_fragment_list(StreamName=name, Fragments=numbers)
    try:
        body = answer["Payload"].read()
    finally:
        answer["Payload"].close()
    assert body[:4] == bytes.fromhex("1a45dfa3"), f"payload is not EBML: starts {body[:8]!r}"
    assert _IDR[1:] in body, "archived fragment does not carry the ingested slice bytes"
    assert b"AWS_KINESISVIDEO_FRAGMENT_NUMBER" in body and numbers[0].encode() in body, (
        f"archived fragment does not tag its fragment number {numbers[0]!r}"
    )

    missing = ctx.unique_name("sim2real-kvam-absent-")
    got = _refusal(lambda: reader.get_media_for_fragment_list(StreamName=missing, Fragments=numbers))
    expected = ("ResourceNotFoundException", _NOT_FOUND)
    assert got == expected, f"unknown stream: expected {expected!r}, got {got!r}"

    kv.delete_stream(StreamARN=arn)
    _until_gone(kv, name)
    got = _refusal(lambda: reader.get_media_for_fragment_list(StreamName=name, Fragments=numbers))
    expected = ("ResourceNotFoundException", _NOT_FOUND)
    assert got == expected, f"deleted stream: expected {expected!r}, got {got!r}"


def _refusal(call):
    """The (code, message) a call is refused with; a call that succeeds fails the check."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call was expected to be refused but it succeeded")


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


def _until_gone(kv, name, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = kv.describe_stream(StreamName=name)["StreamInfo"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted stream still described as {status!r} after {budget_s}s")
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
