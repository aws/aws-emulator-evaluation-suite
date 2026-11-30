"""get-hls-streaming-session-url-hevc-mpeg-ts-container-rejected."""
from __future__ import annotations

import hashlib
import http.client
import json
import ssl
import time
import urllib.parse
import urllib.request

from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-hls-streaming-session-url-hevc-mpeg-ts-container-rejected"
GROUP = "playback-codec-validation"
SERVICES = ["kinesis-video-archived-media"]

# One 64x64 H.265 Main access unit: its HEVCDecoderConfigurationRecord and the 4-byte
# length-prefixed VPS, SPS, PPS and IDR slice NAL units of the frame.
_HVCC = bytes.fromhex(
    "0104080000009fa8000000001ef000fcfdf8f800000f03a00001001740010c01ffff0408000003009fa80000"
    "0300001eba0240a1000100274201010408000003009fa800000300001ea020810596ea4932bc05a020000003"
    "00200000030021a2000100074401c172b02240"
)
_HEVC_SAMPLE = bytes.fromhex(
    "0000001740010c01ffff0408000003009fa800000300001eba0240000000274201010408000003009fa80000"
    "0300001ea020810596ea4932bc05a02000000300200000030021000000074401c172b02240000000132801af"
    "78eb0201fe617ff693e97484545479c0"
)
_HEVC = "V_MPEGH/ISO/HEVC"

_STREAM_GONE = "ResourceNotFoundException"


def _id_bytes(element_id: int) -> bytes:
    return element_id.to_bytes((element_id.bit_length() + 7) // 8, "big")


def _element(element_id: int, body: bytes) -> bytes:
    """One EBML element with a 4-byte size field (bodies here stay far below 256 MiB)."""
    assert len(body) < (1 << 28) - 1, f"EBML body of {len(body)} bytes overflows a 4-byte size"
    return _id_bytes(element_id) + (0x10000000 | len(body)).to_bytes(4, "big") + body


def _unsigned(value: int) -> bytes:
    return value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")


def _video_track(codec_id: str, codec_private: bytes, width: int, height: int) -> bytes:
    return _element(0xAE, b"".join([
        _element(0xD7, _unsigned(1)),
        _element(0x73C5, _unsigned(1)),
        _element(0x83, _unsigned(1)),
        _element(0x86, codec_id.encode()),
        _element(0x63A2, codec_private),
        _element(0xE0, _element(0xB0, _unsigned(width)) + _element(0xBA, _unsigned(height))),
    ]))


def _matroska(tracks: list, frames: list) -> bytes:
    """A Matroska stream holding one Cluster, which the stream stores as one fragment.

    ``frames`` is ``[(track_number, payload)]``; each becomes a key-frame SimpleBlock at offset 0.
    """
    ebml_header = _element(0x1A45DFA3, b"".join([
        _element(0x4282, b"matroska"),
        _element(0x4287, _unsigned(2)),
        _element(0x4285, _unsigned(2)),
    ]))
    info = _element(0x1549A966, _element(0x2AD7B1, _unsigned(1_000_000)))
    blocks = b"".join(
        _element(0xA3, bytes([0x80 | number, 0x00, 0x00, 0x80]) + payload)
        for number, payload in frames
    )
    cluster = _element(0x1F43B675, _element(0xE7, _unsigned(0)) + blocks)
    unknown_size_segment = bytes.fromhex("1853806701ffffffffffffff")
    return (
        ebml_header + unknown_size_segment + info
        + _element(0x1654AE6B, b"".join(tracks)) + cluster
    )


def _tls(ctx):
    """The TLS context ctx.http_verify asks for."""
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _acks(raw: bytes) -> list:
    """The JSON acknowledgement objects PutMedia streams back, in the order they arrived."""
    decoder, text, found, pos = json.JSONDecoder(), raw.decode("utf-8", "replace"), [], 0
    while True:
        start = text.find("{", pos)
        if start < 0:
            return found
        try:
            obj, pos = decoder.raw_decode(text, start)
        except ValueError:
            return found
        found.append(obj)


def _ingest(ctx, kv, stream_name: str, body: bytes, producer_start: float) -> None:
    """PutMedia over signed HTTP (no SDK models it), read until the fragment is PERSISTED."""
    endpoint = kv.get_data_endpoint(StreamName=stream_name, APIName="PUT_MEDIA")["DataEndpoint"]
    target = urllib.parse.urlparse(ctx.endpoint_url(endpoint))
    request = AWSRequest(
        method="POST",
        url=f"{target.scheme}://{target.netloc}/putMedia",
        data=body,
        headers={
            "x-amzn-stream-name": stream_name,
            "x-amzn-fragment-timecode-type": "RELATIVE",
            "x-amzn-producer-start-timestamp": f"{producer_start:.3f}",
            "x-amz-content-sha256": hashlib.sha256(body).hexdigest(),
            "Content-Type": "application/octet-stream",
        },
    )
    kv._request_signer.sign("PutMedia", request, signing_name="kinesisvideo")
    if target.scheme == "https":
        connection = http.client.HTTPSConnection(target.netloc, timeout=20, context=_tls(ctx))
    else:
        connection = http.client.HTTPConnection(target.netloc, timeout=20)
    received = b""
    try:
        connection.request("POST", "/putMedia", body=body, headers=dict(request.headers.items()))
        response = connection.getresponse()
        assert response.status == 200, (
            f"PutMedia answered HTTP {response.status}: {response.read(300)!r}"
        )
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            chunk = response.read1(4096)
            if not chunk:
                break
            received += chunk
            events = [a.get("EventType") for a in _acks(received)]
            if "PERSISTED" in events or "ERROR" in events:
                break
    finally:
        connection.close()
    acks = _acks(received)
    persisted = [a for a in acks if a.get("EventType") == "PERSISTED"]
    assert len(persisted) == 1, f"expected one PERSISTED ack for one Cluster, got {acks!r}"


def _stream(ctx, kv, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    arn = kv.create_stream(
        StreamName=name, DataRetentionInHours=1, MediaType="video/h264",
        Tags={"sim2real": CHECK},
    )["StreamARN"]
    ctx.on_cleanup(_teardown(lambda a=arn: kv.delete_stream(StreamARN=a), _STREAM_GONE))
    deadline = time.monotonic() + 120
    while True:
        status = kv.describe_stream(StreamName=name)["StreamInfo"]["Status"]
        if status == "ACTIVE":
            return name
        assert time.monotonic() < deadline, f"stream stayed {status!r} instead of ACTIVE"
        time.sleep(2)


def _reader(ctx, kv, stream_name: str, api_name: str):
    endpoint = kv.get_data_endpoint(StreamName=stream_name, APIName=api_name)["DataEndpoint"]
    return ctx.client("kinesis-video-archived-media", endpoint_url=ctx.endpoint_url(endpoint))


def _window(producer_start: float) -> dict:
    return {
        "FragmentSelectorType": "PRODUCER_TIMESTAMP",
        "TimestampRange": {
            "StartTimestamp": producer_start - 30, "EndTimestamp": producer_start + 300,
        },
    }


def _archived(ctx, kv, stream_name: str, producer_start: float) -> list:
    """Polls ListFragments until the ingested fragment is indexed."""
    reader = _reader(ctx, kv, stream_name, "LIST_FRAGMENTS")
    deadline = time.monotonic() + 60
    while True:
        fragments = reader.list_fragments(
            StreamName=stream_name, FragmentSelector=_window(producer_start)
        )["Fragments"]
        if fragments:
            return fragments
        assert time.monotonic() < deadline, "the PERSISTED fragment never appeared in ListFragments"
        time.sleep(2)


def _fetch(ctx, url: str) -> str:
    """GETs a session URL the service returned; its token is the only credential it needs."""
    with urllib.request.urlopen(ctx.endpoint_url(url), timeout=20, context=_tls(ctx)) as reply:
        return reply.read().decode("utf-8", "replace")


def _hls_url(ctx, kv, stream_name: str, producer_start: float, container: str) -> str:
    reader = _reader(ctx, kv, stream_name, "GET_HLS_STREAMING_SESSION_URL")
    return reader.get_hls_streaming_session_url(
        StreamName=stream_name, PlaybackMode="ON_DEMAND", ContainerFormat=container,
        HLSFragmentSelector=_window(producer_start),
    )["HLSStreamingSessionURL"]


def _refusal(call) -> tuple:
    """(code, message) of the refused call; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _teardown(undo, *gone_codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


@tags(
    "axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
    "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """HLS serves an archived H.265 track only in fragmented MP4: the MPEG_TS container is refused
    with UnsupportedStreamMediaTypeException naming the track's codec ID, on the same stream.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_GetHLSStreamingSessionURL.html
    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/dg/video-playback-requirements.html
    """
    kv = ctx.client("kinesisvideo")

    stream = _stream(ctx, kv, "sim2real-kvhls-hevc-")
    start = time.time()
    track = _video_track(_HEVC, _HVCC, 64, 64)
    _ingest(ctx, kv, stream, _matroska([track], [(1, _HEVC_SAMPLE)]), start)
    listed = _archived(ctx, kv, stream, start)
    assert len(listed) == 1, f"the stream must hold its one ingested fragment, listed {listed!r}"

    playlist = _fetch(ctx, _hls_url(ctx, kv, stream, start, "FRAGMENTED_MP4"))
    assert playlist.startswith("#EXTM3U"), f"the fMP4 session's multivariant playlist is {playlist[:200]!r}"

    got = _refusal(lambda: _hls_url(ctx, kv, stream, start, "MPEG_TS"))
    expected = (
        "UnsupportedStreamMediaTypeException",
        "The type of the media is not supported or could not be determined from the media codec "
        f"ids: (track 1: {_HEVC}).",
    )
    assert got == expected, f"HLS MPEG_TS on an H.265 track: expected {expected!r}, got {got!r}"

    again = _fetch(ctx, _hls_url(ctx, kv, stream, start, "FRAGMENTED_MP4"))
    assert again.startswith("#EXTM3U"), (
        f"after the MPEG_TS refusal the fMP4 session's multivariant playlist is {again[:200]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
