"""stream-closed-event-counts-the-characters-of-every-text-event."""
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

CHECK = "stream-closed-event-counts-the-characters-of-every-text-event"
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


_PIECES = (
    ("Counting begins in one event, ", "text"),
    ("continues in a second one, ", "text"),
    ('<speak>and ends <break time="200ms"/>in a third.</speak>', "ssml"),
)


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The StreamClosedEvent ending a stream counts every character of each plain-text TextEvent,
    whitespace included, and of an SSML event only the text SynthesizeSpeech bills for it.
    """
    polly = ctx.client("polly")
    voice = _voice(polly)
    billed = []
    for text, text_type in _PIECES:
        unary = polly.synthesize_speech(Text=text, TextType=text_type, OutputFormat="pcm",
                                        **voice)
        unary["AudioStream"].read()
        billed.append(unary["RequestCharacters"])
    # Surrounding whitespace is not billed.
    plain = [len(text.strip()) for text, text_type in _PIECES if text_type == "text"]
    assert billed[:2] == plain, (
        f"SynthesizeSpeech billed {billed[:2]!r} for plain text of stripped lengths {plain!r}"
    )

    steps = [_text_event(text, text_type) for text, text_type in _PIECES]
    result = _stream(ctx, polly, dict(voice, OutputFormat="pcm"), steps + [_close_event(), None])
    assert result["status"] == 200, (
        f"HTTP status {result['status']!r}, body {result['body'][:300]!r}"
    )
    kinds = _kinds(result["events"])
    assert kinds.count("StreamClosedEvent") == 1 and kinds[-1] == "StreamClosedEvent", (
        f"events arrived as {kinds!r}; expected exactly one StreamClosedEvent, last"
    )
    assert "AudioEvent" in kinds, f"no AudioEvent preceded the close: {kinds!r}"
    closed_headers, closed_payload = result["events"][-1]
    assert closed_headers.get(":content-type") == "application/json", (
        f"StreamClosedEvent content type {closed_headers.get(':content-type')!r}"
    )
    closed = json.loads(closed_payload)
    # Each plain-text event counts in full, the spaces that join the pieces included.
    expected = sum(len(text) for text, text_type in _PIECES if text_type == "text") + billed[2]
    assert closed == {"RequestCharacters": expected}, (
        f"StreamClosedEvent was {closed!r}; the plain pieces are {plain!r} characters stripped, "
        f"the SSML piece bills {billed[2]!r}, and the stream should count {expected}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
