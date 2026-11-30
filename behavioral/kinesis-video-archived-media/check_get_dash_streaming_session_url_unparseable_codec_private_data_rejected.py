"""get-dash-streaming-session-url-unparseable-codec-private-data-rejected."""
from __future__ import annotations

import http.client
import json
import ssl
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-dash-streaming-session-url-unparseable-codec-private-data-rejected"
GROUP = "overly-permissive"
SERVICES = ["kinesis-video-archived-media"]

# One 96x64 H.264 constrained-baseline access unit: sequence and picture parameter sets, IDR slice.
SEQ_PARAMS = bytes.fromhex("6742c00adc626c0440000003004000000ca3c489e0")
PIC_PARAMS = bytes.fromhex("68ce0f2c80")
IDR_SLICE = bytes.fromhex(
    "65888404bc462800097dc7000138c8e00023f727272727275d75d75d75d75d75d75d75d75d78"
)
# An AVCDecoderConfigurationRecord holding only its version byte.
VERSION_ONLY_RECORD = bytes([0x01])


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An ON_DEMAND DASH session is refused with InvalidCodecPrivateDataException for archived H.264
    whose codec private data is not a parseable AVC record, while a well-formed record yields a
    session whose manifest is an MPD with one 96x64 video representation.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_GetDASHStreamingSessionURL.html
    """
    kv = ctx.client("kinesisvideo")

    good = _new_stream(ctx, kv, "sim2real-dashcpd-ok-")
    good_t0 = _push_frame(ctx, kv, good, _avc_record(SEQ_PARAMS, PIC_PARAMS))
    good_frags = _fragments_after(ctx, kv, good, good_t0)
    assert len(good_frags) == 1, f"well-formed stream: expected 1 archived fragment, got {good_frags!r}"
    session_url = _dash_session(ctx, kv, good, good_t0)
    path = urllib.parse.urlsplit(session_url).path
    assert path.endswith("/getDASHManifest.mpd"), f"session URL must address the manifest, got {path!r}"
    status, manifest = _fetch_text(ctx, session_url)
    assert status == 200, f"manifest fetch answered HTTP {status!r}"
    root = ET.fromstring(manifest)
    assert root.tag.endswith("}MPD") or root.tag == "MPD", f"manifest root is {root.tag!r}, not MPD"
    reps = [el for el in root.iter() if el.tag.split("}")[-1] == "Representation"]
    sizes = [(r.get("width"), r.get("height")) for r in reps]
    assert sizes == [("96", "64")], f"expected one 96x64 video representation, got {sizes!r}"

    bad = _new_stream(ctx, kv, "sim2real-dashcpd-bad-")
    bad_t0 = _push_frame(ctx, kv, bad, VERSION_ONLY_RECORD)
    bad_frags = _fragments_after(ctx, kv, bad, bad_t0)
    assert len(bad_frags) == 1, (
        f"the fragment with unparseable codec private data must still be archived, got {bad_frags!r}"
    )

    refused = _refusal(lambda: _dash_session(ctx, kv, bad, bad_t0))
    expected = ("InvalidCodecPrivateDataException", "Could not parse CPD in AVC (H.264) format.")
    assert refused == expected, f"DASH session over an unparseable record: expected {expected!r}, got {refused!r}"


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
    raise AssertionError("GetDASHStreamingSessionURL returned a session where a refusal was expected")


def _new_stream(ctx, kv, prefix):
    name = ctx.unique_name(prefix)
    arn = kv.create_stream(
        StreamName=name, MediaType="video/h264", DataRetentionInHours=2, Tags={"sim2real": CHECK}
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


def _dash_session(ctx, kv, name, t0):
    reader = _media_client(ctx, kv, name, "GET_DASH_STREAMING_SESSION_URL")
    return reader.get_dash_streaming_session_url(
        StreamName=name,
        PlaybackMode="ON_DEMAND",
        DASHFragmentSelector={
            "FragmentSelectorType": "PRODUCER_TIMESTAMP",
            "TimestampRange": {"StartTimestamp": t0 - 5, "EndTimestamp": t0 + 120},
        },
    )["DASHStreamingSessionURL"]


def _fetch_text(ctx, url):
    """GET a URL the service published, verifying its certificate against the target's trust."""
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    with urllib.request.urlopen(ctx.endpoint_url(url), timeout=30, context=tls) as resp:
        return resp.status, resp.read().decode("utf-8")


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

def _push_frame(ctx, kv, name, codec_private):
    """Ingest one keyframe at the current time; returns its producer time in epoch seconds."""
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
        while time.monotonic() < deadline and "PERSISTED" not in events:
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
    assert "PERSISTED" in events, f"PutMedia never acknowledged PERSISTED; acks {events!r}"
    return t0


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
