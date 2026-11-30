"""bidirectional-stream-input-gap-past-55-seconds-ends-with-validation-exception."""
from __future__ import annotations

import base64
import concurrent.futures
import datetime
import hashlib
import hmac
import io
import json
import struct
import threading
import time
import uuid
import zlib
from urllib.parse import quote, urlsplit

from awscrt import http as crt_http
from awscrt import io as crt_io
from botocore.auth import SigV4Auth
from botocore.exceptions import ClientError
from botocore.awsrequest import AWSRequest

from behavioral_harness import tags

CHECK = "bidirectional-stream-input-gap-past-55-seconds-ends-with-validation-exception"
GROUP = "bidirectional-stream-idle-timeout"
SERVICES = ["bedrock-runtime"]

MODEL = "amazon.nova-2-sonic-v1:0"
IDLE_LIMIT_S = 55
KEEPALIVE_S = 30
_RATE = 16000
# Half a second of 16 kHz, 16-bit mono silence.
_SILENCE = base64.b64encode(bytes(_RATE)).decode()
_STRING, _BYTES, _TIMESTAMP = 7, 6, 8


def _header(name: str, kind: int, value) -> bytes:
    """One binary event-stream header."""
    raw = name.encode()
    head = struct.pack(">B", len(raw)) + raw + struct.pack(">B", kind)
    if kind == _TIMESTAMP:
        return head + struct.pack(">q", value)
    data = value.encode() if isinstance(value, str) else value
    return head + struct.pack(">H", len(data)) + data


def _message(headers: bytes, payload: bytes) -> bytes:
    """An event-stream message: prelude, its CRC, headers, payload and the message CRC."""
    prelude = struct.pack(">II", 16 + len(headers) + len(payload), len(headers))
    prelude += struct.pack(">I", zlib.crc32(prelude))
    framed = prelude + headers + payload
    return framed + struct.pack(">I", zlib.crc32(framed))


def _split(buf: bytes) -> tuple[list[tuple[dict, bytes]], bytes]:
    """Complete messages at the front of ``buf`` with their string headers, and the remainder."""
    found, pos = [], 0
    while len(buf) - pos >= 12:
        total, hlen = struct.unpack(">II", buf[pos:pos + 8])
        if len(buf) - pos < total:
            break
        raw = buf[pos + 12:pos + 12 + hlen]
        headers, i = {}, 0
        while i < len(raw):
            name = raw[i + 1:i + 1 + raw[i]].decode()
            i += 1 + raw[i]
            kind = raw[i]
            i += 1
            if kind == _TIMESTAMP:
                i += 8
                continue
            if kind not in (_STRING, _BYTES):
                raise AssertionError(f"unexpected event-stream header type {kind} on {name!r}")
            (size,) = struct.unpack(">H", raw[i:i + 2])
            value = raw[i + 2:i + 2 + size]
            headers[name] = value.decode() if kind == _STRING else value
            i += 2 + size
        found.append((headers, buf[pos + 12 + hlen:pos + total - 4]))
        pos += total
    return found, buf[pos:]


class _Duplex:
    """One SigV4 event-signed HTTP/2 session against the runtime endpoint the client uses."""

    def __init__(self, ctx, rt):
        self._ctx, self._rt = ctx, rt
        self._creds = rt._request_signer._credentials.get_frozen_credentials()
        self._service = rt._request_signer.signing_name
        self._pending = b""
        self._lock = threading.Lock()
        self.received: list[tuple[dict, bytes]] = []
        self.status = None

    def _signing_key(self, day: str) -> bytes:
        key = ("AWS4" + self._creds.secret_key).encode()
        for part in (day, self._ctx.region, self._service, "aws4_request"):
            key = hmac.new(key, part.encode(), hashlib.sha256).digest()
        return key

    def open(self, model: str) -> None:
        base = urlsplit(self._rt.meta.endpoint_url)
        secure = base.scheme == "https"
        port = base.port or (443 if secure else 80)
        path = f"/model/{quote(model, safe='')}/invoke-with-bidirectional-stream"
        req = AWSRequest(method="POST", url=self._rt.meta.endpoint_url + path, headers={
            "Content-Type": "application/vnd.amazon.eventstream",
            "X-Amz-Content-SHA256": "STREAMING-AWS4-HMAC-SHA256-EVENTS",
        })
        SigV4Auth(self._creds, self._service, self._ctx.region).add_auth(req)
        # The request signature seeds the chain every event signature extends.
        self._prior = req.headers["Authorization"].rsplit("Signature=", 1)[1]
        headers = list(req.headers.items()) + [("host", base.netloc)]
        loop = crt_io.EventLoopGroup(1)
        bootstrap = crt_io.ClientBootstrap(loop, crt_io.DefaultHostResolver(loop))
        tls = None
        if secure:
            opts = crt_io.TlsContextOptions()
            opts.alpn_list = ["h2"]
            if self._ctx.http_verify is False:
                opts.verify_peer = False
            elif isinstance(self._ctx.http_verify, str):
                opts.override_default_trust_store_from_path(ca_filepath=self._ctx.http_verify)
            tls = crt_io.ClientTlsContext(opts).new_connection_options()
            tls.set_server_name(base.hostname)
        self._conn = crt_http.Http2ClientConnection.new(
            host_name=base.hostname, port=port, bootstrap=bootstrap, tls_connection_options=tls
        ).result(20)
        self._ctx.on_cleanup(self._conn.close)
        self._stream = self._conn.request(
            crt_http.HttpRequest("POST", path, crt_http.HttpHeaders(headers)),
            on_response=self._on_response, on_body=self._on_body, manual_write=True,
        )
        self._stream.activate()

    def _on_response(self, http_stream, status_code, headers, **kwargs) -> None:
        self.status = status_code

    def _on_body(self, http_stream, chunk, **kwargs) -> None:
        with self._lock:
            messages, self._pending = _split(self._pending + chunk)
            self.received.extend(messages)

    def send(self, event: dict) -> None:
        """Send one input chunk inside a signed envelope chained to the previous signature."""
        body = json.dumps({"bytes": base64.b64encode(json.dumps(event).encode()).decode()})
        inner = _message(
            _header(":event-type", _STRING, "chunk")
            + _header(":content-type", _STRING, "application/json")
            + _header(":message-type", _STRING, "event"),
            body.encode(),
        )
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        day = now.strftime("%Y%m%d")
        date = _header(":date", _TIMESTAMP, int(now.timestamp()) * 1000)
        to_sign = "\n".join([
            "AWS4-HMAC-SHA256-PAYLOAD", now.strftime("%Y%m%dT%H%M%SZ"),
            f"{day}/{self._ctx.region}/{self._service}/aws4_request", self._prior,
            hashlib.sha256(date).hexdigest(), hashlib.sha256(inner).hexdigest(),
        ])
        signature = hmac.new(self._signing_key(day), to_sign.encode(), hashlib.sha256).digest()
        self._prior = signature.hex()
        envelope = _message(date + _header(":chunk-signature", _BYTES, signature), inner)
        self._stream.write_data(io.BytesIO(envelope)).result(20)

    def outputs(self) -> list[tuple[str, str, dict]]:
        """(message type, event or exception type, decoded body) for everything received."""
        with self._lock:
            got = list(self.received)
        out = []
        for headers, payload in got:
            kind = headers.get(":message-type")
            name = headers.get(":event-type") or headers.get(":exception-type")
            doc = json.loads(payload)
            if kind == "event" and name == "chunk":
                doc = json.loads(base64.b64decode(doc["bytes"]))["event"]
            out.append((kind, name, doc))
        return out

    def until(self, what: str, pred, budget_s: float) -> list[tuple[str, str, dict]]:
        """Poll the received outputs until ``pred`` holds; raise naming ``what`` otherwise."""
        deadline = time.monotonic() + min(budget_s, self._ctx.time_left())
        while True:
            seen = self.outputs()
            if pred(seen):
                return seen
            if time.monotonic() > deadline:
                raise AssertionError(f"timed out waiting for {what}; received {seen!r}")
            time.sleep(0.5)

    def ended(self, budget_s: float) -> bool:
        """Whether the service closed its half of the HTTP/2 stream within the budget."""
        try:
            self._stream.remote_end_stream_future.result(min(budget_s, self._ctx.time_left()))
        except (TimeoutError, concurrent.futures.TimeoutError):
            return False
        return True


def _unary_refusal(fn) -> tuple[int, str, str]:
    """(status, code, message) of a refused unary call; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], exc.response["Error"]["Code"],
                exc.response["Error"]["Message"])
    raise AssertionError(f"a unary call to the speech-to-speech model succeeded: {answer!r}")


def _exceptions(outputs) -> list[tuple[str, dict]]:
    return [(name, doc) for kind, name, doc in outputs if kind == "exception"]


def _session_id(outputs) -> str:
    """The one session id the usage events report, checked to be a canonical UUID."""
    ids = {doc["usageEvent"]["sessionId"] for _, _, doc in outputs if "usageEvent" in doc}
    assert len(ids) == 1, f"usage events named {len(ids)} session ids, not one: {ids!r}"
    (sid,) = ids
    assert isinstance(sid, str) and str(uuid.UUID(sid)) == sid, (
        f"the usageEvent sessionId {sid!r} is not a canonical UUID"
    )
    return sid


def _fixed_text(message: str, session_id: str) -> str:
    """The message after its 'RequestId=<session id> : ' prefix, which must name the session."""
    prefix, sep, rest = message.partition(" : ")
    assert sep and prefix == f"RequestId={session_id}", (
        f"the exception message {message!r} does not open with RequestId={session_id}"
    )
    return rest


# timing:real-time — lease: 55 s https://docs.aws.amazon.com/guidance/latest/agentic-vehicle-experience-on-aws/ca-voice.html
@tags("axis:rejection", "cap:c4", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """Audio sent within 55 s keeps a bidirectional session open; once input stops for longer, the
    200 stream ends with one validationException naming the 55-second gap limit. The same model is
    refused on unary Converse with a 400 ValidationException.

    Reference: https://docs.aws.amazon.com/nova/latest/nova2-userguide/sonic-input-events.html
    """
    rt = ctx.client("bedrock-runtime")
    # The speech-to-speech model is served only over the bidirectional stream.
    unary = _unary_refusal(lambda: rt.converse(
        modelId=MODEL, messages=[{"role": "user", "content": [{"text": "Hello."}]}]
    ))
    assert unary == (400, "ValidationException",
                     "This action doesn't support the model that you provided. Try again with a "
                     "supported text or chat model."), (
        f"Converse on the bidirectional-only model answered {unary!r}"
    )
    duplex = _Duplex(ctx, rt)
    duplex.open(MODEL)
    prompt, system, audio = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
    for event in (
        {"sessionStart": {"inferenceConfiguration": {"maxTokens": 64, "topP": 0.9,
                                                     "temperature": 0.7}}},
        {"promptStart": {"promptName": prompt,
                         "textOutputConfiguration": {"mediaType": "text/plain"},
                         "audioOutputConfiguration": {
                             "mediaType": "audio/lpcm", "sampleRateHertz": _RATE,
                             "sampleSizeBits": 16, "channelCount": 1, "voiceId": "matthew",
                             "encoding": "base64", "audioType": "SPEECH"}}},
        {"contentStart": {"promptName": prompt, "contentName": system, "type": "TEXT",
                          "interactive": False, "role": "SYSTEM",
                          "textInputConfiguration": {"mediaType": "text/plain"}}},
        {"textInput": {"promptName": prompt, "contentName": system,
                       "content": "Reply only when spoken to."}},
        {"contentEnd": {"promptName": prompt, "contentName": system}},
        {"contentStart": {"promptName": prompt, "contentName": audio, "type": "AUDIO",
                          "interactive": True, "role": "USER",
                          "audioInputConfiguration": {
                              "mediaType": "audio/lpcm", "sampleRateHertz": _RATE,
                              "sampleSizeBits": 16, "channelCount": 1, "audioType": "SPEECH",
                              "encoding": "base64"}}},
        {"audioInput": {"promptName": prompt, "contentName": audio, "content": _SILENCE}},
    ):
        duplex.send({"event": event})
    first_input = time.monotonic()
    usage = duplex.until("a usageEvent for the session",
                         lambda seen: any("usageEvent" in doc for _, _, doc in seen), 60)
    assert duplex.status == 200, f"the bidirectional stream opened with HTTP {duplex.status!r}"
    session_id = _session_id(usage)

    # A keep-alive inside the limit: the session must still be open when it is sent.
    keepalive_at = time.monotonic() + KEEPALIVE_S
    while time.monotonic() < keepalive_at:
        early = _exceptions(duplex.outputs())
        assert not early, f"the session ended while input gaps were under {IDLE_LIMIT_S} s: {early!r}"
        time.sleep(1)
    duplex.send({"event": {"audioInput": {"promptName": prompt, "contentName": audio,
                                          "content": _SILENCE}}})
    last_input = time.monotonic()

    duplex.until("the idle-input exception", lambda got: bool(_exceptions(got)),
                 IDLE_LIMIT_S + 90)
    refused_at = time.monotonic()
    waited = refused_at - last_input
    # elapsed-bound: the limit is a documented minimum gap, so the refusal may not come earlier.
    assert waited >= IDLE_LIMIT_S - 5, (
        f"the stream was refused {waited:.0f} s after the last input, before the "
        f"{IDLE_LIMIT_S} s gap limit"
    )
    # elapsed-bound: an idle clock the keep-alive did not restart would fire ~55 s after the first
    # input, about 25 s after the keep-alive.
    since_first = refused_at - first_input
    assert since_first >= KEEPALIVE_S + IDLE_LIMIT_S - 5, (
        f"the stream was refused {since_first:.0f} s after the first input: the keep-alive sent "
        f"{KEEPALIVE_S} s in did not restart the {IDLE_LIMIT_S} s gap clock"
    )
    assert duplex.ended(30), "the service kept its half of the stream open after the exception"
    seen = duplex.outputs()
    raised = _exceptions(seen)
    assert [name for name, _ in raised] == ["validationException"], (
        f"the idle stream must end with exactly one validationException; got {raised!r}"
    )
    assert set(raised[0][1]) == {"message"}, f"validationException body {raised[0][1]!r}"
    text = _fixed_text(raised[0][1]["message"], session_id)
    assert text == (
        "Timed out waiting for audio bytes or interactive content. Please ensure gaps between "
        f"audio bytes and interactive content are less than {IDLE_LIMIT_S} seconds."
    ), f"the idle-input exception text is {text!r}"
    assert seen[-1][0] == "exception", f"events followed the exception: {seen[-3:]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
