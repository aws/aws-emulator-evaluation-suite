"""get-images-window-between-fragments-rejected."""
from __future__ import annotations

import base64
import hashlib
import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-images-window-between-fragments-rejected"
GROUP = "images"
SERVICES = ["kinesis-video-archived-media"]

# A 48x32 baseline H.264 picture pair: one parameter set, a green and a magenta intra picture.
SEQ_PARAMS = bytes.fromhex("6742c00ad90d6c044000000300400000030083c48992")
PIC_PARAMS = bytes.fromhex("68cb83cb20")
GREEN_IDR = bytes.fromhex("658884057c46280008c8c700012538e0002a0f27275d75e0")
MAGENTA_IDR = bytes.fromhex("658884057c4628000adbc700012528e0002a0d27275d75e0")
FIRST_AT_S, SECOND_AT_S = 0, 6
GAP_FROM_S, GAP_TO_S = 2, 4
NO_FRAGMENTS = "No fragments found in the stream for the GetImages request."


@tags(
    "axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
    "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """GetImages over a window lying wholly between two ingested fragments is refused as having no
    fragments, while the same window stretched to the later fragment answers NO_MEDIA for each
    empty instant beside that fragment's extracted picture.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_GetImages.html
    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_reader_Image.html
    """
    kv = ctx.client("kinesisvideo")
    stream = _own_stream(ctx, kv)
    base = float(int(time.time()) - 20)
    persisted = _put_frames(ctx, kv, stream, base,
                            [(FIRST_AT_S * 1000, GREEN_IDR), (SECOND_AT_S * 1000, MAGENTA_IDR)])
    assert len(persisted) == 2, f"PutMedia must persist both fragments, got {persisted!r}"
    _until_listed(ctx, kv, stream, base, 2)

    reader = _reader(ctx, kv, stream, "GET_IMAGES")

    def images(start_s, end_s):
        return reader.get_images(
            StreamName=stream, ImageSelectorType="PRODUCER_TIMESTAMP",
            StartTimestamp=base + start_s, EndTimestamp=base + end_s, SamplingInterval=1000,
            Format="JPEG", MaxResults=10,
        )

    for at_s in (FIRST_AT_S, SECOND_AT_S):
        control = images(at_s, at_s + 0.5)["Images"]
        seen = [(_at(e, base), e.get("Error"), "ImageContent" in e) for e in control]
        assert seen == [(float(at_s), None, True)], (
            f"the picture ingested at +{at_s}s must be extracted with no Error, got {seen!r}"
        )
        jpeg = base64.b64decode(control[0]["ImageContent"])
        assert jpeg[:2] == b"\xff\xd8" and jpeg[-2:] == b"\xff\xd9", (
            f"the picture at +{at_s}s must come back as a whole JPEG, starts {jpeg[:4]!r}"
        )

    refused = _refusal(lambda: images(GAP_FROM_S, GAP_TO_S))
    assert refused == ("ResourceNotFoundException", NO_FRAGMENTS), (
        f"a window from +{GAP_FROM_S}s to +{GAP_TO_S}s holds no fragment and must be refused with "
        f"ResourceNotFoundException {NO_FRAGMENTS!r}, got {refused!r}"
    )

    answer = images(GAP_FROM_S, SECOND_AT_S)
    got = [(_at(e, base), e.get("Error"), "ImageContent" in e) for e in answer["Images"]]
    want = [(float(s), "NO_MEDIA", False) for s in range(GAP_FROM_S, SECOND_AT_S)]
    want.append((float(SECOND_AT_S), None, True))
    assert got == want, (
        f"stretched to the fragment at +{SECOND_AT_S}s the window must answer NO_MEDIA for each "
        f"empty instant and the picture at +{SECOND_AT_S}s, expected {want!r}, got {got!r}"
    )
    assert "NextToken" not in answer, (
        f"{len(want)} entries fit one page of 10, yet a NextToken came back: {sorted(answer)!r}"
    )


def _refusal(call):
    """(code, message) the call is refused with; a call that answers raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(
        f"expected a refusal, the call answered {len(result.get('Images', []))} entries"
    )


def _at(entry, base):
    """Seconds from the producer base time to one entry's sampled instant."""
    return round(entry["TimeStamp"].timestamp() - base, 3)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_stream(ctx, kv):
    """A video stream of this check's own with one hour of retention, ACTIVE."""
    name = ctx.unique_name("sim2real-kvgap-")
    arn = kv.create_stream(
        StreamName=name, DataRetentionInHours=1, MediaType="video/h264",
        Tags={"sim2real": CHECK},
    )["StreamARN"]
    ctx.on_cleanup(_teardown(lambda a=arn: kv.delete_stream(StreamARN=a),
                             "ResourceNotFoundException"))
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(120.0, left / 3))
    while True:
        status = kv.describe_stream(StreamName=name)["StreamInfo"]["Status"]
        if status == "ACTIVE":
            return name
        if time.monotonic() > deadline:
            raise AssertionError(f"stream never became ACTIVE, last status {status!r}")
        time.sleep(2)


def _reader(ctx, kv, stream, api):
    published = kv.get_data_endpoint(StreamName=stream, APIName=api)["DataEndpoint"]
    return ctx.client("kinesis-video-archived-media", endpoint_url=ctx.endpoint_url(published))


def _until_listed(ctx, kv, stream, base, count):
    """Waits until ListFragments shows ``count`` fragments around the producer base time."""
    reader = _reader(ctx, kv, stream, "LIST_FRAGMENTS")
    selector = {"FragmentSelectorType": "PRODUCER_TIMESTAMP",
                "TimestampRange": {"StartTimestamp": base - 60, "EndTimestamp": base + 120}}
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(90.0, left / 3))
    while True:
        listed, token = [], None
        while True:
            page = reader.list_fragments(StreamName=stream, FragmentSelector=selector,
                                         **({"NextToken": token} if token else {}))
            listed += page["Fragments"]
            token = page.get("NextToken")
            if not token:
                break
        if len(listed) >= count:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"ListFragments showed {len(listed)} of {count} fragments")
        time.sleep(2)


def _ebml_size(n):
    width = 1
    while n >= (1 << (7 * width)) - 1:
        width += 1
    return ((1 << (7 * width)) | n).to_bytes(width, "big")


def _el(element_id, payload):
    return bytes.fromhex(element_id) + _ebml_size(len(payload)) + payload


def _uint(value):
    return value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")


def _mkv(frames):
    """A Matroska stream with one Cluster per (timecode ms, IDR NAL), each its own fragment."""
    avcc = (bytes([1, SEQ_PARAMS[1], SEQ_PARAMS[2], SEQ_PARAMS[3], 0xFF, 0xE1])
            + len(SEQ_PARAMS).to_bytes(2, "big") + SEQ_PARAMS
            + bytes([1]) + len(PIC_PARAMS).to_bytes(2, "big") + PIC_PARAMS)
    ebml = _el("1a45dfa3", _el("4286", _uint(1)) + _el("42f7", _uint(1)) + _el("42f2", _uint(4))
               + _el("42f3", _uint(8)) + _el("4282", b"matroska") + _el("4287", _uint(2))
               + _el("4285", _uint(2)))
    info = _el("1549a966", _el("2ad7b1", _uint(1_000_000)) + _el("4d80", b"gap-producer")
               + _el("5741", b"gap-producer"))
    entry = _el("ae", _el("d7", _uint(1)) + _el("73c5", _uint(7)) + _el("83", _uint(1))
                + _el("86", b"V_MPEG4/ISO/AVC") + _el("63a2", avcc)
                + _el("e0", _el("b0", _uint(48)) + _el("ba", _uint(32))))
    body = b""
    for timecode, idr in frames:
        simple_block = bytes([0x81, 0, 0, 0x80]) + len(idr).to_bytes(4, "big") + idr
        body += _el("1f43b675", _el("e7", _uint(timecode)) + _el("a3", simple_block))
    segment_open = bytes.fromhex("18538067") + bytes.fromhex("01ffffffffffffff")
    return ebml + segment_open + info + _el("1654ae6b", entry) + body


def _put_frames(ctx, kv, stream, base, frames):
    """Sends the frames with a SigV4-signed PutMedia; returns the PERSISTED fragment numbers."""
    payload = _mkv(frames)
    published = kv.get_data_endpoint(StreamName=stream, APIName="PUT_MEDIA")["DataEndpoint"]
    url = ctx.endpoint_url(published).rstrip("/") + "/putMedia"
    signed = AWSRequest(method="POST", url=url, data=payload, headers={
        "x-amzn-stream-name": stream,
        "x-amzn-fragment-timecode-type": "RELATIVE",
        "x-amzn-producer-start-timestamp": f"{base:.3f}",
        "x-amz-content-sha256": hashlib.sha256(payload).hexdigest(),
        "Content-Type": "application/octet-stream",
    })
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    SigV4Auth(creds, "kinesisvideo", ctx.region).add_auth(signed)
    acks, buffered = [], ""
    with requests.post(url, data=payload, headers=dict(signed.headers), stream=True,
                       verify=ctx.http_verify, timeout=(15, 30)) as reply:
        assert reply.status_code == 200, (
            f"PutMedia answered HTTP {reply.status_code!r}: {reply.text[:300]!r}"
        )
        deadline = time.monotonic() + 60.0
        for chunk in reply.iter_content(chunk_size=None):
            buffered += chunk.decode("utf-8", "replace")
            acks = _acks(buffered)
            errors = [a for a in acks if a.get("EventType") == "ERROR"]
            assert not errors, f"PutMedia acknowledged an error: {errors!r}"
            if sum(a.get("EventType") == "PERSISTED" for a in acks) >= len(frames):
                break
            if time.monotonic() > deadline:
                break
    return [a["FragmentNumber"] for a in acks if a.get("EventType") == "PERSISTED"]


def _acks(text):
    """The JSON acknowledgement objects in a PutMedia response body read so far."""
    decoder, found, at = json.JSONDecoder(), [], 0
    while True:
        at = text.find("{", at)
        if at < 0:
            return found
        try:
            value, end = decoder.raw_decode(text, at)
        except ValueError:
            return found
        found.append(value)
        at = end


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
