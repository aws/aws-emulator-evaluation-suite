"""get-media-for-fragment-list-returns-only-the-named-fragments."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-media-for-fragment-list-returns-only-the-named-fragments"
GROUP = "media-data-plane"
SERVICES = ["kinesis-video-archived-media"]

# An 80x48 H.264 constrained-baseline parameter set and one IDR slice.
_SPS = base64.b64decode("Z0LACtxXsBEAAAMAAQAAAwACDxIngA==")
_PPS = base64.b64decode("aM4PLIA=")
_IDR = base64.b64decode("ZYiEBLxGKAAKKMcAASjI4AAkZycnJyddddddddddeA==")
_FRAGMENTS = 3


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetMediaForFragmentList returns the media of exactly the fragments it names, each chunk
    tagged with its fragment number and the producer and server timestamps ListFragments reports.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_GetMediaForFragmentList.html
    """
    kv = ctx.client("kinesisvideo")
    name = _open_stream(ctx, kv, "sim2real-kvam-gmffl-")
    start = time.time()
    persisted = _put_media(ctx, kv, name, _matroska(_FRAGMENTS), start, _FRAGMENTS)
    fragments = _listed(ctx, kv, name, start, _FRAGMENTS)
    numbers = [f["FragmentNumber"] for f in fragments]
    assert sorted(numbers) == sorted(persisted), (
        f"ListFragments {numbers!r} must list the PERSISTED fragments {persisted!r}"
    )

    named = [numbers[2], numbers[0]]
    reader = _reader(ctx, kv, name, "GET_MEDIA_FOR_FRAGMENT_LIST")
    reply = reader.get_media_for_fragment_list(StreamName=name, Fragments=named)
    payload = reply["Payload"]
    try:
        body = payload.read()
    finally:
        payload.close()
    assert reply["ContentType"] == "video/webm", f"ContentType {reply['ContentType']!r}"
    assert body[:4] == b"\x1a\x45\xdf\xa3", f"payload is not EBML/Matroska: {body[:16]!r}"

    tagged = _tag_values(body, b"AWS_KINESISVIDEO_FRAGMENT_NUMBER")
    assert sorted(tagged) == sorted(named), (
        f"chunks tagged with fragment numbers {tagged!r}, expected exactly {named!r}"
    )
    assert _marker(2) in body and _marker(0) in body, "a named fragment's frame is missing"
    assert _marker(1) not in body, "the payload carries the frame of a fragment it did not name"
    by_number = {f["FragmentNumber"]: f for f in fragments}
    for tag, field in (
        (b"AWS_KINESISVIDEO_PRODUCER_TIMESTAMP", "ProducerTimestamp"),
        (b"AWS_KINESISVIDEO_SERVER_TIMESTAMP", "ServerTimestamp"),
    ):
        got = dict(zip(tagged, _tag_values(body, tag)))
        want = {n: f"{by_number[n][field].timestamp():.3f}" for n in named}
        assert got == want, f"{tag.decode()} per fragment {got!r}, ListFragments {field} {want!r}"


def _tag_values(body, tag_name):
    """Every TagString that follows a SimpleTag TagName equal to tag_name, in order."""
    values, at = [], 0
    while True:
        at = body.find(b"\x45\xa3", at)
        if at < 0:
            return values
        size, width = _read_size(body, at + 2)
        start = at + 2 + width
        if body[start:start + size] != tag_name:
            at += 1
            continue
        at = start + size
        assert body[at:at + 2] == b"\x44\x87", f"no TagString after {tag_name!r}: {body[at:at + 8]!r}"
        size, width = _read_size(body, at + 2)
        values.append(body[at + 2 + width:at + 2 + width + size].decode())


def _read_size(buf, at):
    first = buf[at]
    width = 1
    while width <= 8 and not first & (0x80 >> (width - 1)):
        width += 1
    value = first & ((0x80 >> (width - 1)) - 1)
    for byte in buf[at + 1:at + width]:
        value = (value << 8) | byte
    return value, width


# --- stream, ingest and listing helpers ----------------------------------------------

def _teardown(undo, *not_found):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gone(kv, arn, budget_s=120.0):
    """Delete the stream and wait until DescribeStream no longer finds it."""
    kv.delete_stream(StreamARN=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            kv.describe_stream(StreamARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"stream still described {budget_s}s after DeleteStream")
        time.sleep(2)


def _open_stream(ctx, kv, prefix):
    """A one-hour-retention H.264 stream of this check's own, deleted at the end, once ACTIVE."""
    name = ctx.unique_name(prefix)
    arn = kv.create_stream(
        StreamName=name, MediaType="video/h264", DataRetentionInHours=1,
        Tags={"sim2real": CHECK},
    )["StreamARN"]
    ctx.on_cleanup(_teardown(lambda a=arn: _gone(kv, a), "ResourceNotFoundException"))
    deadline = time.monotonic() + 120
    while True:
        state = kv.describe_stream(StreamARN=arn)["StreamInfo"]["Status"]
        if state == "ACTIVE":
            return name
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {name!r} still {state!r} after 120s")
        time.sleep(2)


def _reader(ctx, kv, name, api):
    host = kv.get_data_endpoint(StreamName=name, APIName=api)["DataEndpoint"]
    return ctx.client("kinesis-video-archived-media", endpoint_url=ctx.endpoint_url(host))


def _ebml_size(n):
    width = 1
    while n >= (1 << (7 * width)) - 1:
        width += 1
    return ((1 << (7 * width)) | n).to_bytes(width, "big")


def _element(ident, body):
    return ident + _ebml_size(len(body)) + body


def _unsigned(n):
    return n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


def _sample(index):
    """One AVCC-framed access unit: the IDR slice with a trailer that tells the fragments apart."""
    nal = _IDR + _marker(index)
    return len(nal).to_bytes(4, "big") + nal


def _marker(index):
    return f"<fragment {index} of the check>".encode()


def _matroska(count):
    """An H.264 Matroska stream with one key-frame Cluster, and so one fragment, per second."""
    sps, pps = _SPS, _PPS
    avcc = (
        bytes([1, sps[1], sps[2], sps[3], 0xFF, 0xE1]) + len(sps).to_bytes(2, "big") + sps
        + bytes([1]) + len(pps).to_bytes(2, "big") + pps
    )
    ebml = _element(b"\x1a\x45\xdf\xa3", b"".join(
        _element(i, v) for i, v in [
            (b"\x42\x86", _unsigned(1)), (b"\x42\xf7", _unsigned(1)), (b"\x42\xf2", _unsigned(4)),
            (b"\x42\xf3", _unsigned(8)), (b"\x42\x82", b"matroska"), (b"\x42\x87", _unsigned(2)),
            (b"\x42\x85", _unsigned(2)),
        ]
    ))
    segment_info = _element(
        b"\x15\x49\xa9\x66",
        _element(b"\x2a\xd7\xb1", _unsigned(1_000_000))
        + _element(b"\x4d\x80", b"media-check") + _element(b"\x57\x41", b"media-check"),
    )
    entry = _element(b"\xae", b"".join([
        _element(b"\xd7", _unsigned(1)), _element(b"\x73\xc5", _unsigned(1)),
        _element(b"\x83", _unsigned(1)), _element(b"\x86", b"V_MPEG4/ISO/AVC"),
        _element(b"\x63\xa2", avcc),
        _element(b"\xe0", _element(b"\xb0", _unsigned(80)) + _element(b"\xba", _unsigned(48))),
    ]))
    out = ebml + b"\x18\x53\x80\x67" + b"\x01\xff\xff\xff\xff\xff\xff\xff" + segment_info
    out += _element(b"\x16\x54\xae\x6b", entry)
    for index in range(count):
        simple_block = b"\x81" + b"\x00\x00" + b"\x80" + _sample(index)
        out += _element(
            b"\x1f\x43\xb6\x75",
            _element(b"\xe7", _unsigned(index * 1000)) + _element(b"\xa3", simple_block),
        )
    return out


def _put_media(ctx, kv, name, body, producer_start, want, budget_s=60.0):
    """PutMedia, SigV4-signed over HTTP; returns the fragment numbers acknowledged PERSISTED."""
    host = kv.get_data_endpoint(StreamName=name, APIName="PUT_MEDIA")["DataEndpoint"]
    url = ctx.endpoint_url(host).rstrip("/") + "/putMedia"
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    request = AWSRequest(method="POST", url=url, data=body, headers={
        "x-amzn-stream-name": name,
        "x-amzn-fragment-timecode-type": "RELATIVE",
        "x-amzn-producer-start-timestamp": f"{producer_start:.3f}",
        "x-amz-content-sha256": hashlib.sha256(body).hexdigest(),
        "Content-Type": "application/octet-stream",
    })
    SigV4Auth(creds, "kinesisvideo", ctx.region).add_auth(request)
    acks, text = [], ""
    deadline = time.monotonic() + budget_s
    with requests.post(url, data=body, headers=dict(request.headers), stream=True,
                       verify=ctx.http_verify, timeout=(15, 30)) as reply:
        assert reply.status_code == 200, (
            f"PutMedia answered HTTP {reply.status_code!r}: {reply.text[:300]!r}"
        )
        for chunk in reply.iter_content(chunk_size=None):
            text += chunk.decode("utf-8", "replace")
            acks = [json.loads(raw) for raw in re.findall(r"\{[^{}]*\}", text)]
            errors = [a for a in acks if a.get("EventType") == "ERROR"]
            assert not errors, f"PutMedia acknowledged an error: {errors!r}"
            if sum(a.get("EventType") == "PERSISTED" for a in acks) >= want:
                break
            if time.monotonic() > deadline:
                break
    persisted = [a["FragmentNumber"] for a in acks if a.get("EventType") == "PERSISTED"]
    assert len(persisted) == want, f"expected {want} PERSISTED acknowledgements, got {acks!r}"
    return persisted


def _listed(ctx, kv, name, start, want, budget_s=90.0):
    """Every fragment ListFragments reports in the window, oldest first, once ``want`` show."""
    reader = _reader(ctx, kv, name, "LIST_FRAGMENTS")
    selector = {
        "FragmentSelectorType": "PRODUCER_TIMESTAMP",
        "TimestampRange": {"StartTimestamp": start - 30, "EndTimestamp": start + 300},
    }
    deadline = time.monotonic() + budget_s
    while True:
        found, token = [], None
        while True:
            page = reader.list_fragments(
                StreamName=name, FragmentSelector=selector,
                **({"NextToken": token} if token else {}),
            )
            found += page["Fragments"]
            token = page.get("NextToken")
            if not token:
                break
        if len(found) >= want:
            return sorted(found, key=lambda f: f["ProducerTimestamp"])
        if time.monotonic() > deadline:
            raise AssertionError(f"ListFragments showed {len(found)} of {want} after {budget_s}s")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
