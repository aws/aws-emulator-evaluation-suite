"""image-generation-object-metadata-names-its-fragment-and-timestamps."""
from __future__ import annotations

from datetime import datetime, timezone
import http.client
import json
import os
import ssl
import subprocess
import tempfile
import time
import urllib.parse

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "image-generation-object-metadata-names-its-fragment-and-timestamps"
GROUP = "image-generation"
SERVICES = ["kinesisvideo", "s3"]

# Fragments are one key frame each, this far apart in producer time.
_SPACING_MS = 2000


def _teardown(undo, *not_found):
    """A cleanup that returns only on the resource's own not-found codes and raises the rest."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _cap(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 30.0))


def _key_frames(count):
    """``count`` 320x240 H.264 IDR pictures from ffmpeg's test source: (sps, pps, [nal, ...])."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "pictures.h264")
        done = subprocess.run(
            ["ffmpeg", "-hide_banner", "-loglevel", "error", "-f", "lavfi",
             "-i", "testsrc=size=320x240:rate=1", "-frames:v", str(count),
             "-c:v", "libx264", "-profile:v", "baseline", "-pix_fmt", "yuv420p",
             "-x264-params", "keyint=1:scenecut=0", "-f", "h264", path],
            capture_output=True, text=True, timeout=120,
        )
        assert done.returncode == 0, f"ffmpeg could not encode the pictures: {done.stderr[-400:]!r}"
        with open(path, "rb") as fh:
            annex_b = fh.read()
    units = [u.rstrip(b"\x00") for u in annex_b.split(b"\x00\x00\x01")]
    units = [u for u in units if u]
    kinds = [u[0] & 0x1F for u in units]
    pictures = [u for u, k in zip(units, kinds) if k == 5]
    assert 7 in kinds and 8 in kinds and len(pictures) == count, (
        f"expected SPS, PPS and {count} IDR units, got NAL types {kinds!r}"
    )
    return units[kinds.index(7)], units[kinds.index(8)], pictures


def _vsize(n):
    for width in range(1, 9):
        if n < (1 << (7 * width)) - 1:
            return (n | (1 << (7 * width))).to_bytes(width, "big")
    raise AssertionError(f"an EBML size of {n} does not fit eight bytes")


def _elem(element_id, body):
    return element_id + _vsize(len(body)) + body


def _uint(n):
    return n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


def _matroska(sps, pps, pictures, start_ms, tag_sets):
    """A Matroska segment of one Cluster per picture at absolute millisecond timecodes; each
    Cluster is followed by a Tags element holding its (name[, value]) simple tags, if any."""
    avcc = (bytes([1, sps[1], sps[2], sps[3], 0xFF, 0xE1]) + len(sps).to_bytes(2, "big") + sps
            + b"\x01" + len(pps).to_bytes(2, "big") + pps)
    ebml = _elem(b"\x1a\x45\xdf\xa3", _elem(b"\x42\x82", b"matroska")
                 + _elem(b"\x42\x87", _uint(2)) + _elem(b"\x42\x85", _uint(2)))
    info = _elem(b"\x15\x49\xa9\x66", _elem(b"\x2a\xd7\xb1", _uint(1_000_000))
                 + _elem(b"\x4d\x80", b"check") + _elem(b"\x57\x41", b"check"))
    video = _elem(b"\xe0", _elem(b"\xb0", _uint(320)) + _elem(b"\xba", _uint(240)))
    entry = _elem(b"\xae", _elem(b"\xd7", _uint(1)) + _elem(b"\x73\xc5", _uint(1))
                  + _elem(b"\x83", _uint(1)) + _elem(b"\x86", b"V_MPEG4/ISO/AVC")
                  + _elem(b"\x63\xa2", avcc) + video)
    # Segment of unknown size, so Clusters can follow in a stream.
    out = ebml + b"\x18\x53\x80\x67\x01\xff\xff\xff\xff\xff\xff\xff" + info
    out += _elem(b"\x16\x54\xae\x6b", entry)
    for index, (picture, simple_tags) in enumerate(zip(pictures, tag_sets)):
        block = b"\x81\x00\x00\x80" + len(picture).to_bytes(4, "big") + picture
        cluster = _elem(b"\xe7", _uint(start_ms + index * _SPACING_MS)) + _elem(b"\xa3", block)
        out += _elem(b"\x1f\x43\xb6\x75", cluster)
        if simple_tags:
            body = b""
            for pair in simple_tags:
                one = _elem(b"\x45\xa3", pair[0].encode())
                if len(pair) > 1:
                    one += _elem(b"\x44\x87", pair[1].encode())
                body += _elem(b"\x67\xc8", one)
            out += _elem(b"\x12\x54\xc3\x67", _elem(b"\x73\x73", body))
    return out


def _put_media(ctx, kv, stream, body, start_ms, fragments):
    """PutMedia (in no SDK), SigV4-signed by hand to the ingest host GetDataEndpoint names;
    reads acknowledgements until ``fragments`` are PERSISTED or one is an ERROR."""
    host = kv.get_data_endpoint(StreamName=stream, APIName="PUT_MEDIA")["DataEndpoint"]
    url = urllib.parse.urlparse(ctx.endpoint_url(host))
    request = AWSRequest(method="POST", url=f"{url.scheme}://{url.netloc}/putMedia", data=body,
                         headers={
                             "x-amzn-stream-name": stream,
                             "x-amzn-fragment-timecode-type": "ABSOLUTE",
                             "x-amzn-producer-start-timestamp": f"{start_ms / 1000:.3f}",
                             "x-amz-content-sha256": "UNSIGNED-PAYLOAD",
                             "Content-Type": "application/octet-stream",
                         })
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))

    class _StreamingAuth(SigV4Auth):
        def payload(self, request):
            return "UNSIGNED-PAYLOAD"

    _StreamingAuth(creds, "kinesisvideo", ctx.region).add_auth(request)
    if url.scheme == "http":
        conn = http.client.HTTPConnection(url.netloc, timeout=60)
    else:
        conn = http.client.HTTPSConnection(url.netloc, timeout=60,
                                           context=_ssl_context(ctx.http_verify))
    acks, pending = [], ""
    decoder = json.JSONDecoder()
    try:
        conn.request("POST", "/putMedia", body=body, headers=dict(request.headers.items()))
        response = conn.getresponse()
        assert response.status == 200, (
            f"PutMedia answered HTTP {response.status}: {response.read()[:300]!r}"
        )
        while sum(a.get("EventType") == "PERSISTED" for a in acks) < fragments:
            if any(a.get("EventType") == "ERROR" for a in acks):
                break
            chunk = response.read1(4096)
            if not chunk:
                break
            pending += chunk.decode()
            while pending.strip():
                try:
                    ack, end = decoder.raw_decode(pending.lstrip())
                except ValueError:
                    break
                acks.append(ack)
                pending = pending.lstrip()[end:]
    finally:
        conn.close()
    persisted = {a["FragmentTimecode"]: a["FragmentNumber"]
                 for a in acks if a.get("EventType") == "PERSISTED"}
    assert len(persisted) == fragments, (
        f"expected {fragments} fragments PERSISTED, got acknowledgements {acks!r}"
    )
    return persisted


def _imaging_stream(ctx, kv, s3, image_format, extra_config=None):
    """A bucket and an ACTIVE stream whose image generation delivers to it: (stream, bucket)."""
    bucket = ctx.unique_name("sim2real-xsvc-kvsimg").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)

    def _drop_bucket():
        # An image still in flight when the stream went can land late: empty, then delete, a few rounds.
        for attempt in range(5):
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=bucket, Key=obj["Key"])
            try:
                s3.delete_bucket(Bucket=bucket)
                return
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 4:
                    raise
            time.sleep(2 ** attempt)

    ctx.on_cleanup(_teardown(_drop_bucket, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    stream = ctx.unique_name("sim2real-xsvc-kvsimg")
    arn = kv.create_stream(StreamName=stream, DataRetentionInHours=1,
                           Tags={"sim2real": CHECK})["StreamARN"]

    def _drop_stream():
        kv.delete_stream(StreamARN=arn)
        gone_by = time.monotonic() + 120.0
        while True:
            try:
                kv.describe_stream(StreamARN=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > gone_by:
                raise AssertionError(f"stream {stream!r} still listed 120 s after DeleteStream")
            time.sleep(2)

    ctx.on_cleanup(_teardown(_drop_stream, "ResourceNotFoundException"))
    deadline = time.monotonic() + _cap(ctx, 120.0)
    status = kv.describe_stream(StreamARN=arn)["StreamInfo"]["Status"]
    while status != "ACTIVE" and time.monotonic() < deadline:
        time.sleep(2)
        status = kv.describe_stream(StreamARN=arn)["StreamInfo"]["Status"]
    assert status == "ACTIVE", f"stream {stream!r} never became ACTIVE; last status {status!r}"
    config = {
        "Status": "ENABLED", "ImageSelectorType": "PRODUCER_TIMESTAMP",
        "DestinationConfig": {"Uri": f"s3://{bucket}", "DestinationRegion": ctx.region},
        "SamplingInterval": 1000, "Format": image_format, "WidthPixels": 320, "HeightPixels": 240,
        **(extra_config or {}),
    }
    kv.update_image_generation_configuration(StreamARN=arn, ImageGenerationConfiguration=config)
    return stream, bucket


def _keys(s3, bucket):
    return sorted(obj["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
                  for obj in page.get("Contents", []))


def _deliver(ctx, s3, bucket, send, lead_ms):
    """Send a session until an image names each of its tagged timecodes; a newly enabled
    configuration can take a minute to start, so a session sent earlier may get none.
    ``send(start_ms)`` returns the tagged timecodes. Returns (start_ms, {timecode: [key]}, sent)."""
    sent = []
    for _ in range(3):
        start_ms = int(time.time() * 1000) - lead_ms
        tagged = send(start_ms)
        sent.append(start_ms)
        deadline = time.monotonic() + _cap(ctx, 75.0)
        while True:
            keys = _keys(s3, bucket)
            named = {t: [k for k in keys if f"_{t}_" in k] for t in tagged}
            if all(named.values()):
                return start_ms, named, sent
            if time.monotonic() > deadline:
                break
            time.sleep(2)
    raise AssertionError(
        f"in {len(sent)} sessions no image named every tagged timecode; bucket holds {keys!r}"
    )


def _list_fragments(ctx, kv, stream, start_ms, end_ms):
    """Every archived fragment whose producer timestamp lies in [start_ms, end_ms], paginated."""
    host = kv.get_data_endpoint(StreamName=stream, APIName="LIST_FRAGMENTS")["DataEndpoint"]
    archive = ctx.client("kinesis-video-archived-media", endpoint_url=host)
    window = {"FragmentSelectorType": "PRODUCER_TIMESTAMP", "TimestampRange": {
        "StartTimestamp": datetime.fromtimestamp(start_ms / 1000, timezone.utc),
        "EndTimestamp": datetime.fromtimestamp(end_ms / 1000, timezone.utc)}}
    found = []
    for page in archive.get_paginator("list_fragments").paginate(
            StreamName=stream, FragmentSelector=window):
        found.extend(page["Fragments"])
    return found


def _millis(moment):
    return round(moment.timestamp() * 1000)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """Each generated image's S3 metadata names the fragment number, producer and server timestamps
    of the fragment it came from, as ListFragments reports them, with an image/jpeg content type.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/dg/s3-real-time-image-create.html
    """
    require_tools("ffmpeg")
    kv = ctx.client("kinesisvideo")
    s3 = ctx.client("s3")
    stream, bucket = _imaging_stream(ctx, kv, s3, "JPEG", {"FormatConfig": {"JPEGQuality": "80"}})
    sps, pps, pictures = _key_frames(2)
    tag_sets = [[("AWS_KINESISVIDEO_IMAGE_GENERATION",)]] * 2
    persisted = {}

    def send(start_ms):
        body = _matroska(sps, pps, pictures, start_ms, tag_sets)
        persisted.update(_put_media(ctx, kv, stream, body, start_ms, 2))
        return [start_ms, start_ms + _SPACING_MS]

    start_ms, named, _ = _deliver(ctx, s3, bucket, send, 6000)
    timecodes = [start_ms, start_ms + _SPACING_MS]
    archived = {_millis(f["ProducerTimestamp"]): f
                for f in _list_fragments(ctx, kv, stream, start_ms, timecodes[-1])}
    assert sorted(archived) == timecodes, (
        f"expected archived fragments at {timecodes!r}, ListFragments has {sorted(archived)!r}"
    )

    numbers = set()
    for timecode in timecodes:
        fragment = archived[timecode]
        assert fragment["FragmentNumber"] == persisted[timecode], (
            f"ListFragments numbers the fragment at {timecode} {fragment['FragmentNumber']!r}, "
            f"PutMedia acknowledged it as {persisted[timecode]!r}"
        )
        for key in named[timecode]:
            head = s3.head_object(Bucket=bucket, Key=key)
            meta = head["Metadata"]
            assert head["ContentType"] == "image/jpeg", (
                f"expected ContentType 'image/jpeg' on {key!r}, got {head['ContentType']!r}"
            )
            assert meta.get("aws_kinesisvideo_fragment_number") == fragment["FragmentNumber"], (
                f"expected fragment number {fragment['FragmentNumber']!r} on {key!r}, "
                f"metadata is {meta!r}"
            )
            assert meta.get("aws_kinesisvideo_producer_timestamp") == str(timecode), (
                f"expected producer timestamp {str(timecode)!r} on {key!r}, metadata is {meta!r}"
            )
            server_ms = str(_millis(fragment["ServerTimestamp"]))
            assert meta.get("aws_kinesisvideo_server_timestamp") == server_ms, (
                f"expected server timestamp {server_ms!r} on {key!r}, metadata is {meta!r}"
            )
            numbers.add(meta["aws_kinesisvideo_fragment_number"])
    assert len(numbers) == 2, f"expected the two images to name two fragments, got {numbers!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
