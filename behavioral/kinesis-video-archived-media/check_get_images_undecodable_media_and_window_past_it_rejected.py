"""get-images-undecodable-media-and-window-past-it-rejected."""
from __future__ import annotations

import base64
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

CHECK = "get-images-undecodable-media-and-window-past-it-rejected"
GROUP = "images"
SERVICES = ["kinesis-video-archived-media"]

# A 32x32 baseline H.264 parameter set pair, one flat-colour IDR picture, and frame bytes that
# are no coded picture at all.
SPS = bytes.fromhex("6742c00adc96c044000003000400000300083c489e")
PPS = bytes.fromhex("68ce0f2c80")
IDR_PICTURE = bytes.fromhex("65888404bc462800097dc7000138c8e00023f7275d78")
NOT_A_PICTURE = bytes(range(1, 23))
SIDE_PX = 32
NO_FRAGMENTS = "No fragments found in the stream for the GetImages request."


@tags(
    "axis:rejection", "cap:c2", "cap:c6", "concern:data-plane", "concern:negative-classes",
    "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """GetImages over undecodable frames still answers, refusing every entry (MEDIA_ERROR at the
    frames, NO_MEDIA after them), while a decodable picture in the same stream is extracted; a
    window past all fragments is refused.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_GetImages.html
    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_Image.html
    """
    kv = ctx.client("kinesisvideo")
    stream = _new_stream(ctx, kv)
    origin = float(int(time.time()) - 30)
    frames = [(0, IDR_PICTURE), (2000, NOT_A_PICTURE), (3000, NOT_A_PICTURE)]
    acks = _put_media(ctx, kv, stream, origin, frames)
    assert acks.count("PERSISTED") == len(frames), (
        f"PutMedia must persist {len(frames)} fragments, acknowledged {acks!r}"
    )
    _wait_for_fragments(ctx, kv, stream, origin, len(frames))
    images = _archived_client(ctx, kv, stream, "GET_IMAGES")

    def _ask(start_s, end_s):
        return images.get_images(
            StreamName=stream, ImageSelectorType="PRODUCER_TIMESTAMP",
            StartTimestamp=origin + start_s, EndTimestamp=origin + end_s, SamplingInterval=1000,
            Format="JPEG", MaxResults=25,
        )

    control = _ask(0, 0.5)["Images"]
    assert [(_offset(e, origin), e.get("Error")) for e in control] == [(0.0, None)], (
        "the decodable picture at 0 s must be extracted with no Error, got "
        f"{[(_offset(e, origin), e.get('Error'), 'ImageContent' in e) for e in control]!r}"
    )
    picture = base64.b64decode(control[0]["ImageContent"])
    assert picture[:2] == b"\xff\xd8" and picture[-2:] == b"\xff\xd9", (
        f"the extracted picture must be a complete JPEG, starts {picture[:4]!r}"
    )

    answer = _ask(2, 4)
    got = [(_offset(e, origin), e.get("Error"), "ImageContent" in e) for e in answer["Images"]]
    assert got == [(2.0, "MEDIA_ERROR", False), (3.0, "MEDIA_ERROR", False),
                   (4.0, "NO_MEDIA", False)], (
        "every entry must be refused: MEDIA_ERROR at the undecodable frames (2 s, 3 s), "
        f"NO_MEDIA after them (4 s), none with ImageContent; got {got!r}"
    )

    refused = _refusal(lambda: _ask(5, 7))
    assert refused == ("ResourceNotFoundException", NO_FRAGMENTS), (
        f"a window past every fragment must be refused with ResourceNotFoundException "
        f"{NO_FRAGMENTS!r}, got {refused!r}"
    )


def _offset(entry, origin):
    """Seconds from the producer origin to one GetImages entry's sampling instant."""
    return round(entry["TimeStamp"].timestamp() - origin, 3)


def _refusal(call):
    """(code, message) the call is refused with; a call that succeeds raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {len(result.get('Images', []))} entries")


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
    """Matroska with an H.264 track 1 and one Cluster, which KVS stores as one fragment, per frame."""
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
    opener = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
    connection = opener(target.netloc, timeout=20)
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
