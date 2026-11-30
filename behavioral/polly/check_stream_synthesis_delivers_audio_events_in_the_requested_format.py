"""stream-synthesis-delivers-audio-events-in-the-requested-format."""
from __future__ import annotations

import binascii
import datetime
import hashlib
import hmac
import io
import json
import struct
import threading
import time
from urllib.parse import urlsplit

from awscrt import http as crt_http
from awscrt import io as crt_io
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.eventstream import EventStreamBuffer

from behavioral_harness import tags

CHECK = "stream-synthesis-delivers-audio-events-in-the-requested-format"
GROUP = "data-plane"
SERVICES = ["polly"]

_VOICE_ID = "Ruth"


def _voice(polly) -> dict:
    """Synthesis parameters for a voice DescribeVoices lists under the generative engine."""
    ids, token = set(), None
    while True:
        page = polly.describe_voices(Engine="generative", LanguageCode="en-US",
                                     **({"NextToken": token} if token else {}))
        ids |= {voice["Id"] for voice in page["Voices"]}
        token = page.get("NextToken")
        if not token:
            break
    assert _VOICE_ID in ids, (
        f"DescribeVoices lists no generative en-US voice {_VOICE_ID!r}: {sorted(ids)!r}"
    )
    return {"Engine": "generative", "VoiceId": _VOICE_ID}


def _hdr(name: str, kind: int, value) -> bytes:
    """One event-stream header: string (7), byte array (6) or timestamp (8)."""
    raw = name.encode()
    head = struct.pack("B", len(raw)) + raw + struct.pack("B", kind)
    if kind == 8:
        return head + struct.pack(">q", value)
    data = value.encode() if isinstance(value, str) else value
    return head + struct.pack(">H", len(data)) + data


def _frame(headers: bytes, payload: bytes) -> bytes:
    """An event-stream message: prelude with its CRC, headers, payload, message CRC."""
    prelude = struct.pack(">II", 16 + len(headers) + len(payload), len(headers))
    prelude += struct.pack(">I", binascii.crc32(prelude) & 0xFFFFFFFF)
    body = prelude + headers + payload
    return body + struct.pack(">I", binascii.crc32(body) & 0xFFFFFFFF)


def _text_event(text: str, text_type: str = "text") -> bytes:
    member = {"Text": text, "TextType": text_type}
    headers = (_hdr(":message-type", 7, "event") + _hdr(":event-type", 7, "TextEvent")
               + _hdr(":content-type", 7, "application/json"))
    return _frame(headers, json.dumps(member).encode())


def _close_event() -> bytes:
    return _frame(_hdr(":message-type", 7, "event") + _hdr(":event-type", 7, "CloseStreamEvent"),
                  b"")


class _ChainSigner:
    """Signs each outbound message with SigV4 chained from the previous signature."""

    def __init__(self, creds, region: str, seed: str):
        self._creds, self._region, self._prev = creds, region, seed

    def sign(self, inner: bytes) -> bytes:
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        day = now.strftime("%Y%m%d")
        scope = f"{day}/{self._region}/polly/aws4_request"
        date_header = _hdr(":date", 8, int(now.timestamp()) * 1000)
        string_to_sign = "\n".join([
            "AWS4-HMAC-SHA256-PAYLOAD", now.strftime("%Y%m%dT%H%M%SZ"), scope, self._prev,
            hashlib.sha256(date_header).hexdigest(), hashlib.sha256(inner).hexdigest(),
        ])
        key = ("AWS4" + self._creds.secret_key).encode()
        for part in (day, self._region, "polly", "aws4_request"):
            key = hmac.new(key, part.encode(), hashlib.sha256).digest()
        self._prev = hmac.new(key, string_to_sign.encode(), hashlib.sha256).hexdigest()
        signature = _hdr(":chunk-signature", 6, bytes.fromhex(self._prev))
        return _frame(date_header + signature, inner)


def _stream(ctx, polly, params: dict, steps: list, *, wait_s: float = 60.0) -> dict:
    """Run StartSpeechSynthesisStream over HTTP/2, writing ``steps`` in order.

    A step is a message to send, a number of seconds to pause, or None to end the input.
    Returns the HTTP status, the response content type, the decoded events and the raw body.
    """
    url = urlsplit(ctx.service_url(f"https://polly.{ctx.region}.amazonaws.com"))
    port = url.port or (443 if url.scheme == "https" else 80)
    creds = polly._request_signer._credentials.get_frozen_credentials()
    headers = {
        "host": url.netloc,
        "content-type": "application/vnd.amazon.eventstream",
        "x-amz-content-sha256": "STREAMING-AWS4-HMAC-SHA256-EVENTS",
    }
    headers.update({f"x-amzn-{name}": value for name, value in params.items()})
    signed = AWSRequest(method="POST", url=f"{url.scheme}://{url.netloc}/v1/synthesisStream",
                        data=b"", headers=headers)
    SigV4Auth(creds, "polly", ctx.region).add_auth(signed)
    signer = _ChainSigner(creds, ctx.region,
                          signed.headers["Authorization"].rsplit("Signature=", 1)[1])

    tls = None
    if url.scheme == "https":
        options = crt_io.TlsContextOptions()
        if isinstance(ctx.http_verify, str):
            options.override_default_trust_store_from_path(ca_filepath=ctx.http_verify)
        tls = crt_io.ClientTlsContext(options).new_connection_options()
        tls.set_server_name(url.hostname)
        tls.set_alpn_list(["h2"])
    conn = crt_http.Http2ClientConnection.new(
        url.hostname, port, tls_connection_options=tls).result(30)
    answer = {"status": None, "headers": {}}
    body = bytearray()
    lock = threading.Lock()

    def on_response(status_code, headers, **_kwargs):
        answer["status"], answer["headers"] = status_code, dict(headers)

    def on_body(chunk, **_kwargs):
        with lock:
            body.extend(chunk)

    try:
        request = crt_http.HttpRequest("POST", "/v1/synthesisStream",
                                       crt_http.HttpHeaders(list(signed.headers.items())))
        stream = conn.request(request, on_response=on_response, on_body=on_body,
                              manual_write=True)
        stream.activate()
        for step in steps:
            if step is None:
                stream.write_data(io.BytesIO(signer.sign(b"")), end_stream=True).result(30)
            elif isinstance(step, (int, float)):
                time.sleep(step)
            else:
                stream.write_data(io.BytesIO(signer.sign(step))).result(30)
        stream.remote_end_stream_future.result(wait_s)
    finally:
        conn.close()

    content_type = answer["headers"].get("content-type", "")
    events = []
    if content_type == "application/vnd.amazon.eventstream":
        buffer = EventStreamBuffer()
        buffer.add_data(bytes(body))
        events = [(dict(message.headers), message.payload) for message in buffer]
    return {"status": answer["status"], "content_type": content_type, "events": events,
            "body": bytes(body)}


def _kinds(events: list) -> list:
    """Each event's ``:event-type`` or ``:exception-type``, in arrival order."""
    return [h.get(":event-type") or h.get(":exception-type") for h, _ in events]


_MPEG_RATES = {3: (44100, 48000, 32000), 2: (22050, 24000, 16000), 0: (11025, 12000, 8000)}


def _mp3_sample_rate(audio: bytes) -> int:
    """The sample rate the first MPEG audio frame header declares, after any ID3v2 tag."""
    start = 0
    if audio[:3] == b"ID3":
        size = audio[6:10]
        start = 10 + ((size[0] << 21) | (size[1] << 14) | (size[2] << 7) | size[3])
    for i in range(start, len(audio) - 3):
        if audio[i] == 0xFF and (audio[i + 1] & 0xE0) == 0xE0:
            version = (audio[i + 1] >> 3) & 0x3
            index = (audio[i + 2] >> 2) & 0x3
            if version in _MPEG_RATES and index < 3:
                return _MPEG_RATES[version][index]
    raise AssertionError(f"no MPEG audio frame header in {len(audio)} bytes of audio")


def _audio_of(result: dict, label: str) -> bytes:
    """Assert ``result`` is audio events closed by one StreamClosedEvent; return the audio."""
    assert result["status"] == 200, (
        f"{label}: HTTP status {result['status']!r}, body {result['body'][:300]!r}"
    )
    kinds = _kinds(result["events"])
    assert len(kinds) >= 2 and kinds[-1] == "StreamClosedEvent", (
        f"{label}: events arrived as {kinds!r}; expected AudioEvents then one StreamClosedEvent"
    )
    assert set(kinds[:-1]) == {"AudioEvent"}, f"{label}: events before the close were {kinds!r}"
    chunks = result["events"][:-1]
    types = {h.get(":content-type") for h, _ in chunks}
    assert types == {"application/octet-stream"}, f"{label}: AudioEvent content types {types!r}"
    empty = [n for n, (_, payload) in enumerate(chunks) if not payload]
    assert not empty, f"{label}: AudioEvents at positions {empty!r} carried no audio"
    return b"".join(payload for _, payload in chunks)


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A synthesis stream delivers its speech as AudioEvents of raw audio in the requested
    format: MP3 frames at the requested sample rate, and 16-bit PCM whose sample count follows
    the requested rate.
    """
    polly = ctx.client("polly")
    voice = _voice(polly)
    text = "Audio arrives as a stream of separate chunks."
    mp3 = _audio_of(_stream(ctx, polly, dict(voice, OutputFormat="mp3", SampleRate="22050"),
                            [_text_event(text), _close_event(), None]), "mp3 at 22050 Hz")
    rate = _mp3_sample_rate(mp3)
    assert rate == 22050, f"the MP3 frames declare {rate} Hz; the stream asked for 22050 Hz"

    pcm = {}
    for hz in ("8000", "16000"):
        pcm[hz] = _audio_of(_stream(ctx, polly, dict(voice, OutputFormat="pcm", SampleRate=hz),
                                    [_text_event(text), _close_event(), None]), f"pcm at {hz} Hz")
        assert len(pcm[hz]) % 2 == 0, (
            f"{len(pcm[hz])} bytes of 16-bit PCM at {hz} Hz is not a whole number of samples"
        )
        assert pcm[hz][:4] != b"RIFF", f"PCM at {hz} Hz arrived wrapped in a WAV container"
    # The same sentence at twice the sample rate carries about twice the samples.
    ratio = len(pcm["16000"]) / len(pcm["8000"])
    assert 1.7 <= ratio <= 2.3, (
        f"PCM at 16000 Hz is {len(pcm['16000'])} bytes and at 8000 Hz {len(pcm['8000'])} bytes, "
        f"a ratio of {ratio:.2f}; the doubled sample rate should double the samples"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
