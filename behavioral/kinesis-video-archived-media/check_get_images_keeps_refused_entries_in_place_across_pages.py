"""get-images-keeps-refused-entries-in-place-across-pages."""
from __future__ import annotations

import base64
import http.client
import json
import re
import socket
import ssl
import time
import urllib.parse

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-images-keeps-refused-entries-in-place-across-pages"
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
PAGE = 2


@tags(
    "axis:happy-path", "cap:c2", "cap:c6", "concern:data-plane", "concern:negative-classes",
    "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """Paged GetImages keeps every NO_MEDIA entry, with no image, at its own sampling instant: the
    pages, joined, equal the one-page answer, and each extracted JPEG shows the colour ingested at
    its instant, the same picture at two instants yielding the same JPEG.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_GetImages.html
    """
    kv = ctx.client("kinesisvideo")
    stream = _new_stream(ctx, kv)
    origin = float(int(time.time()) - 30)
    ingested = [(0, IDR_BLUE), (2000, IDR_ORANGE), (4000, IDR_BLUE)]
    acks = _put_media(ctx, kv, stream, origin, ingested)
    assert acks.count("PERSISTED") == len(ingested), (
        f"PutMedia must persist {len(ingested)} fragments, acknowledged {acks!r}"
    )
    _wait_for_fragments(ctx, kv, stream, origin, len(ingested))
    images = _archived_client(ctx, kv, stream, "GET_IMAGES")
    request = {
        "StreamName": stream, "ImageSelectorType": "PRODUCER_TIMESTAMP",
        "StartTimestamp": origin, "EndTimestamp": origin + 5, "SamplingInterval": 1000,
        "Format": "JPEG",
    }

    whole = images.get_images(MaxResults=25, **request)
    assert "NextToken" not in whole, f"six entries fit one page of 25, got keys {sorted(whole)!r}"
    one_page = [_summary(e, origin) for e in whole["Images"]]

    pages, token = [], None
    for _ in range(6):
        extra = {"NextToken": token} if token else {}
        answer = images.get_images(MaxResults=PAGE, **request, **extra)
        pages.append([_summary(e, origin) for e in answer["Images"]])
        token = answer.get("NextToken")
        if not token:
            break
    assert token is None, f"pagination did not end within six pages: {pages!r}"
    assert [len(p) for p in pages] == [PAGE, PAGE, PAGE], (
        f"six entries at MaxResults {PAGE} must arrive as three full pages, got sizes "
        f"{[len(p) for p in pages]!r}"
    )
    joined = [entry for page in pages for entry in page]
    refused_with_image = [e[0] for e in joined if e[1] == "NO_MEDIA" and e[2] is not None]
    assert not refused_with_image, (
        f"NO_MEDIA entries must carry no ImageContent, yet {refused_with_image!r} s did"
    )
    assert [e[:2] for e in joined] == [
        (0.0, None), (1.0, "NO_MEDIA"), (2.0, None), (3.0, "NO_MEDIA"), (4.0, None),
        (5.0, "NO_MEDIA"),
    ], f"each page must pair a picture with the NO_MEDIA instant after it, got {joined!r}"
    assert joined == one_page, (
        f"the paged entries must equal the one-page answer; paged {joined!r}, one page {one_page!r}"
    )

    jpegs = {e[0]: e[2] for e in joined if e[1] is None}
    for second, picture in jpegs.items():
        assert picture[:2] == b"\xff\xd8" and picture[-2:] == b"\xff\xd9", (
            f"entry at {second} s is not a complete JPEG: starts {picture[:4]!r}"
        )
        assert _jpeg_size(picture) == (SIDE_PX, SIDE_PX), (
            f"entry at {second} s must keep the ingested size, got {_jpeg_size(picture)!r}"
        )
    for second, expected in ((0.0, BLUE), (2.0, ORANGE), (4.0, BLUE)):
        mean = _jpeg_mean_rgb(jpegs[second])
        assert all(abs(m - e) <= COLOUR_TOLERANCE for m, e in zip(mean, expected)), (
            f"entry at {second} s must show the picture ingested there, mean RGB {expected!r}, "
            f"got {mean!r}"
        )
    assert jpegs[0.0] == jpegs[4.0] and jpegs[0.0] != jpegs[2.0], (
        "the same ingested picture at 0 s and 4 s must yield the same JPEG, and the other "
        f"picture at 2 s a different one; sizes {[len(jpegs[s]) for s in sorted(jpegs)]!r}"
    )


def _summary(entry, origin):
    """(offset in s, Error or None, decoded image bytes or None) of one GetImages entry."""
    content = entry.get("ImageContent")
    return (
        round(entry["TimeStamp"].timestamp() - origin, 3),
        entry.get("Error"),
        base64.b64decode(content) if content else None,
    )


def _jpeg_size(data):
    """(width, height) from the first start-of-frame marker of a JPEG."""
    pos = 2
    while pos + 4 <= len(data):
        marker, length = data[pos + 1], int.from_bytes(data[pos + 2:pos + 4], "big")
        if marker in (0xC0, 0xC1, 0xC2):
            height = int.from_bytes(data[pos + 5:pos + 7], "big")
            width = int.from_bytes(data[pos + 7:pos + 9], "big")
            return width, height
        pos += 2 + length
    raise AssertionError("JPEG carries no start-of-frame marker")


def _jpeg_mean_rgb(data):
    """Mean (R, G, B) of a baseline Huffman JPEG, from the DC coefficient of every block."""
    pos, quant, tables, frame = 2, {}, {}, None
    while True:
        marker, length = data[pos + 1], int.from_bytes(data[pos + 2:pos + 4], "big")
        body = data[pos + 4:pos + 2 + length]
        if marker == 0xDB:
            at = 0
            while at < len(body):
                wide, slot = body[at] >> 4, body[at] & 15
                quant[slot] = int.from_bytes(body[at + 1:at + 1 + 1 + wide], "big")
                at += 1 + 64 * (1 + wide)
        elif marker == 0xC4:
            at = 0
            while at < len(body):
                counts = body[at + 1:at + 17]
                symbols = body[at + 17:at + 17 + sum(counts)]
                codes, code, index = {}, 0, 0
                for size, count in enumerate(counts, 1):
                    for _ in range(count):
                        codes[(size, code)] = symbols[index]
                        code, index = code + 1, index + 1
                    code <<= 1
                tables[body[at]] = codes
                at += 17 + len(symbols)
        elif marker == 0xDD:
            assert int.from_bytes(body[:2], "big") == 0, "JPEG uses restart intervals"
        elif marker == 0xC0:
            frame = [(body[6 + 3 * i], body[7 + 3 * i] >> 4, body[7 + 3 * i] & 15, body[8 + 3 * i])
                     for i in range(body[5])]
        elif marker in (0xC1, 0xC2, 0xC3):
            raise AssertionError(f"JPEG is not baseline (SOF marker 0x{marker:02X})")
        elif marker == 0xDA:
            break
        pos += 2 + length
    assert frame and len(frame) == 3, f"expected a 3-component baseline frame, got {frame!r}"
    scan = {body[1 + 2 * i]: (body[2 + 2 * i] >> 4, body[2 + 2 * i] & 15) for i in range(body[0])}
    entropy = data[pos + 2 + length:].split(b"\xff\xd9")[0].replace(b"\xff\x00", b"\xff")
    bits = "".join(f"{byte:08b}" for byte in entropy)
    cursor = 0

    def read(count):
        nonlocal cursor
        value, cursor = bits[cursor:cursor + count], cursor + count
        return int(value, 2) if value else 0

    def decode(codes):
        code = 0
        for size in range(1, 17):
            code = (code << 1) | read(1)
            if (size, code) in codes:
                return codes[(size, code)]
        raise AssertionError("JPEG entropy data holds no valid Huffman code")

    def extend(size):
        value = read(size)
        return value - (1 << size) + 1 if size and value < 1 << (size - 1) else value

    width, height = _jpeg_size(data)
    h_max, v_max = max(c[1] for c in frame), max(c[2] for c in frame)
    mcus = -(-width // (8 * h_max)) * -(-height // (8 * v_max))
    predictor, sums, blocks = {}, {}, {}
    for _ in range(mcus):
        for ident, h, v, slot in frame:
            dc_table, ac_table = scan[ident]
            for _ in range(h * v):
                predictor[ident] = predictor.get(ident, 0) + extend(decode(tables[dc_table]))
                sums[ident] = sums.get(ident, 0) + predictor[ident] * quant[slot]
                blocks[ident] = blocks.get(ident, 0) + 1
                k = 1
                while k < 64:
                    run_size = decode(tables[16 | ac_table])
                    if run_size == 0:
                        break
                    k += (run_size >> 4) + 1
                    read(run_size & 15)
    y, cb, cr = (sums[c[0]] / blocks[c[0]] / 8 + 128 for c in frame)
    return (round(y + 1.402 * (cr - 128)),
            round(y - 0.344136 * (cb - 128) - 0.714136 * (cr - 128)),
            round(y + 1.772 * (cb - 128)))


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
