"""bidirectional-stream-prompt-start-unlisted-output-sample-rate-rejected."""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import io
import json
import queue
import struct
import uuid
import zlib
from urllib.parse import urlsplit

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.eventstream import EventStreamBuffer

from behavioral_harness import tags

CHECK = "bidirectional-stream-prompt-start-unlisted-output-sample-rate-rejected"
GROUP = "event-stream"
SERVICES = ["bedrock-runtime"]

SPEECH_MODEL = "amazon.nova-2-sonic-v1:0"
STREAMING_HASH = "STREAMING-AWS4-HMAC-SHA256-EVENTS"
VOICE = "tiffany"
LISTED_RATE = 24000
UNLISTED_RATE = 44100


def _encode_headers(pairs: list[tuple[str, object]]) -> bytes:
    """Event-stream headers: str as type 7, bytes as type 6, datetime as type 8 (epoch ms)."""
    out = bytearray()
    for name, value in pairs:
        out += struct.pack("B", len(name)) + name.encode()
        if isinstance(value, str):
            raw = value.encode()
            out += b"\x07" + struct.pack(">H", len(raw)) + raw
        elif isinstance(value, bytes):
            out += b"\x06" + struct.pack(">H", len(value)) + value
        else:
            out += b"\x08" + struct.pack(">q", int(value.timestamp() * 1000))
    return bytes(out)


def _message(header_bytes: bytes, payload: bytes) -> bytes:
    prelude = struct.pack(">II", 16 + len(header_bytes) + len(payload), len(header_bytes))
    head = prelude + struct.pack(">I", zlib.crc32(prelude))
    whole = head + header_bytes + payload
    return whole + struct.pack(">I", zlib.crc32(whole))


def _derive_key(secret: str, day: str, region: str) -> bytes:
    key = ("AWS4" + secret).encode()
    for part in (day, region, "bedrock", "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    return key


class _BidiCall:
    """An HTTP/2 duplex call whose every outgoing event carries the chained SigV4 event signature."""

    def __init__(self, ctx, model: str):
        from awscrt import http as crt_http
        from awscrt import io as crt_io

        env = ctx.subprocess_env()
        self._creds = Credentials(
            env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
        )
        self._region = ctx.region
        base = urlsplit(ctx.service_url(f"https://bedrock-runtime.{ctx.region}.amazonaws.com"))
        path = f"/model/{model}/invoke-with-bidirectional-stream"
        signed = AWSRequest(
            method="POST",
            url=f"{base.scheme}://{base.netloc}{path}",
            headers={
                "Content-Type": "application/vnd.amazon.eventstream",
                "X-Amz-Content-SHA256": STREAMING_HASH,
            },
        )
        SigV4Auth(self._creds, "bedrock", self._region).add_auth(signed)
        self._last_sig = signed.headers["Authorization"].rsplit("Signature=", 1)[1]
        headers = [(k, v) for k, v in signed.headers.items()] + [("host", base.netloc)]

        self.inbox: queue.Queue = queue.Queue()
        self.status: int | None = None
        self.content_type: str | None = None
        self.refusal_body = b""
        self._decoder = EventStreamBuffer()
        self._decode_failure: Exception | None = None

        tls = None
        if base.scheme == "https":
            opts = crt_io.TlsContextOptions()
            if isinstance(ctx.http_verify, str):
                opts.override_default_trust_store_from_path(None, ctx.http_verify)
            elif ctx.http_verify is False:
                opts.verify_peer = False
            tls = crt_io.ClientTlsContext(opts).new_connection_options()
            tls.set_server_name(base.hostname)
            tls.set_alpn_list(["h2"])
        loop = crt_io.EventLoopGroup(1)
        boot = crt_io.ClientBootstrap(loop, crt_io.DefaultHostResolver(loop))
        self._conn = crt_http.Http2ClientConnection.new(
            host_name=base.hostname,
            port=base.port or (443 if base.scheme == "https" else 80),
            bootstrap=boot,
            tls_connection_options=tls,
        ).result(30)
        self._stream = self._conn.request(
            crt_http.HttpRequest("POST", path, crt_http.HttpHeaders(headers)),
            on_response=self._got_head,
            on_body=self._got_body,
            manual_write=True,
        )
        self._stream.activate()

    def _got_head(self, status_code, headers, **_):
        self.status = status_code
        self.content_type = dict(headers).get("content-type")

    def _got_body(self, chunk, **_):
        if self.status != 200:
            self.refusal_body += chunk
            return
        try:
            self._decoder.add_data(chunk)
            for msg in self._decoder:
                self.inbox.put((dict(msg.headers), msg.payload))
        except Exception as exc:  # re-raised on the check's thread by receive()
            self._decode_failure = exc

    def _signed(self, inner: bytes) -> bytes:
        now = datetime.datetime.now(datetime.timezone.utc)
        day, stamp = now.strftime("%Y%m%d"), now.strftime("%Y%m%dT%H%M%SZ")
        date_part = _encode_headers([(":date", now.replace(microsecond=0))])
        scope = f"{day}/{self._region}/bedrock/aws4_request"
        text = "\n".join(
            (
                "AWS4-HMAC-SHA256-PAYLOAD",
                stamp,
                scope,
                self._last_sig,
                hashlib.sha256(date_part).hexdigest(),
                hashlib.sha256(inner).hexdigest(),
            )
        )
        sig = hmac.new(
            _derive_key(self._creds.secret_key, day, self._region), text.encode(), hashlib.sha256
        ).digest()
        self._last_sig = sig.hex()
        return _message(date_part + _encode_headers([(":chunk-signature", sig)]), inner)

    def emit(self, event: dict) -> None:
        document = json.dumps({"event": event}).encode()
        payload = json.dumps({"bytes": base64.b64encode(document).decode()}).encode()
        inner = _message(
            _encode_headers(
                [
                    (":message-type", "event"),
                    (":event-type", "chunk"),
                    (":content-type", "application/json"),
                ]
            ),
            payload,
        )
        self._stream.write_data(io.BytesIO(self._signed(inner))).result(15)

    def end_input(self) -> None:
        self._stream.write_data(io.BytesIO(self._signed(b"")), end_stream=True).result(15)

    def receive(self, wait_s: float):
        """The next ('event', name, body) or ('exception', type, body), or None after wait_s."""
        assert self._decode_failure is None, f"undecodable response frame: {self._decode_failure!r}"
        try:
            headers, payload = self.inbox.get(timeout=wait_s)
        except queue.Empty:
            return None
        if headers.get(":message-type") == "event" and headers.get(":event-type") == "chunk":
            ((name, body),) = json.loads(base64.b64decode(json.loads(payload)["bytes"]))[
                "event"
            ].items()
            return ("event", name, body)
        kind = headers.get(":exception-type") or headers.get(":event-type")
        return (headers.get(":message-type"), kind, json.loads(payload or b"{}"))

    def close(self) -> None:
        self._conn.close().result(15)


def _opening(voice: str, rate: int, prompt: str) -> list[dict]:
    """sessionStart, a prompt whose audio output uses the given voice and rate, one system block."""
    return [
        {
            "sessionStart": {
                "inferenceConfiguration": {
                    "maxTokens": 128,
                    "topP": 0.5,
                    "temperature": 0.2,
                }
            }
        },
        {
            "promptStart": {
                "promptName": prompt,
                "textOutputConfiguration": {"mediaType": "text/plain"},
                "audioOutputConfiguration": {
                    "mediaType": "audio/lpcm",
                    "sampleRateHertz": rate,
                    "sampleSizeBits": 16,
                    "channelCount": 1,
                    "voiceId": voice,
                    "encoding": "base64",
                    "audioType": "SPEECH",
                },
            }
        },
        {
            "contentStart": {
                "promptName": prompt,
                "contentName": "instructions",
                "type": "TEXT",
                "interactive": False,
                "role": "SYSTEM",
                "textInputConfiguration": {"mediaType": "text/plain"},
            }
        },
        {
            "textInput": {
                "promptName": prompt,
                "contentName": "instructions",
                "content": "You are a terse assistant.",
            }
        },
        {"contentEnd": {"promptName": prompt, "contentName": "instructions"}},
    ]


def _silent_audio(prompt: str) -> list[dict]:
    """A user audio block of a few frames of silence: a prompt must hold one audio content."""
    zeros = base64.b64encode(bytes(1536)).decode()
    start = {
        "contentStart": {
            "promptName": prompt,
            "contentName": "speech",
            "type": "AUDIO",
            "interactive": True,
            "role": "USER",
            "audioInputConfiguration": {
                "mediaType": "audio/lpcm",
                "sampleRateHertz": 24000,
                "sampleSizeBits": 16,
                "channelCount": 1,
                "audioType": "SPEECH",
                "encoding": "base64",
            },
        }
    }
    frames = [
        {"audioInput": {"promptName": prompt, "contentName": "speech", "content": zeros}}
    ] * 4
    return [start, *frames, {"contentEnd": {"promptName": prompt, "contentName": "speech"}}]


def _drain(call: _BidiCall, until_exception: bool) -> list[tuple]:
    """Every frame the call answers, stopping at its first exception when asked to."""
    got: list[tuple] = []
    while (frame := call.receive(30)) is not None:
        got.append(frame)
        if until_exception and frame[0] != "event":
            break
    return got


def _without_request_id(message: str) -> str:
    """The message after its 'RequestId=<uuid> : ' prefix, the prefix checked for its shape."""
    head, sep, rest = message.partition(" : ")
    key, _, value = head.partition("=")
    assert sep and key == "RequestId" and str(uuid.UUID(value)) == value, (
        f"the exception message {message!r} does not open with 'RequestId=<uuid> : '"
    )
    return rest


@tags(
    "axis:rejection",
    "cap:c6",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Audio output is LPCM at 8000, 16000 or 24000 Hz only: a promptStart at 24000 Hz is served,
    and one at 44100 Hz is refused in-stream with validationException quoting the format.

    Reference: https://docs.aws.amazon.com/nova/latest/nova2-userguide/sonic-input-events.html
    """
    good_prompt = str(uuid.uuid4())
    served = _BidiCall(ctx, SPEECH_MODEL)
    ctx.on_cleanup(served.close)
    for event in _opening(VOICE, LISTED_RATE, good_prompt):
        served.emit(event)
    for event in _silent_audio(good_prompt):
        served.emit(event)
    served.emit({"promptEnd": {"promptName": good_prompt}})
    served.emit({"sessionEnd": {}})
    served.end_input()
    answered = _drain(served, until_exception=False)
    assert served.status == 200, (
        f"output at {LISTED_RATE} Hz opened with HTTP {served.status!r}: "
        f"{served.refusal_body[:300]!r}"
    )
    faults = [f for f in answered if f[0] != "event"]
    assert not faults, f"output at {LISTED_RATE} Hz was refused: {faults!r}"
    usage = [body for _, name, body in answered if name == "usageEvent"]
    assert usage and usage[-1]["totalInputTokens"] > 0, (
        f"the session with output at {LISTED_RATE} Hz reported no input tokens: {answered!r}"
    )

    bad_prompt = str(uuid.uuid4())
    refused = _BidiCall(ctx, SPEECH_MODEL)
    ctx.on_cleanup(refused.close)
    for event in _opening(VOICE, UNLISTED_RATE, bad_prompt):
        refused.emit(event)
    frames = _drain(refused, until_exception=True)
    assert refused.status == 200, (
        f"the {UNLISTED_RATE} Hz session opened with HTTP {refused.status!r}: "
        f"{refused.refusal_body[:300]!r}"
    )
    assert refused.content_type == "application/vnd.amazon.eventstream", (
        f"response content-type {refused.content_type!r}"
    )
    assert frames and frames[-1][0] == "exception", (
        f"output at {UNLISTED_RATE} Hz drew no in-stream exception: {frames!r}"
    )
    assert frames[:-1] == [], f"output preceded the refusal: {frames[:-1]!r}"
    kind, body = frames[-1][1], frames[-1][2]
    assert kind == "validationException" and set(body) == {"message"}, (
        f"output at {UNLISTED_RATE} Hz drew {kind!r} {body!r}"
    )
    text = _without_request_id(body["message"])
    assert text == (
        "Error(s):\nError 1 : Invalid audio format: audio/lpcm;"
        f"sample-rate={UNLISTED_RATE};sample-size-bits=16;channel-count=1;encoding=base64. "
        "Expected LPCM format with sample rate in [8000, 16000, 24000], sample size bits of 16 "
        "and channel count of 1"
    ), f"the {UNLISTED_RATE} Hz refusal text is {text!r}"
    refused.end_input()
    trailing = _drain(refused, until_exception=False)
    assert trailing == [], f"frames followed the in-stream refusal: {trailing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
