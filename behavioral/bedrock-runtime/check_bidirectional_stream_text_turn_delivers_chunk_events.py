"""bidirectional-stream-text-turn-delivers-chunk-events."""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import io
import json
import queue
import struct
import time
import uuid
import zlib
from urllib.parse import quote, urlsplit

from botocore.eventstream import EventStreamBuffer

from behavioral_harness import tags

CHECK = "bidirectional-stream-text-turn-delivers-chunk-events"
GROUP = "event-stream"
SERVICES = ["bedrock-runtime"]

_SONIC = "amazon.nova-2-sonic-v1:0"
_SIGNING = "bedrock"


def _hdr_string(name: str, value: str) -> bytes:
    raw_name, raw_value = name.encode(), value.encode()
    return bytes([len(raw_name)]) + raw_name + b"\x07" + struct.pack(">H", len(raw_value)) + raw_value


def _hdr_bytes(name: str, value: bytes) -> bytes:
    raw_name = name.encode()
    return bytes([len(raw_name)]) + raw_name + b"\x06" + struct.pack(">H", len(value)) + value


def _hdr_time(name: str, millis: int) -> bytes:
    raw_name = name.encode()
    return bytes([len(raw_name)]) + raw_name + b"\x08" + struct.pack(">q", millis)


def _frame(headers: bytes, payload: bytes) -> bytes:
    total = 16 + len(headers) + len(payload)
    prelude = struct.pack(">II", total, len(headers))
    body = prelude + struct.pack(">I", zlib.crc32(prelude)) + headers + payload
    return body + struct.pack(">I", zlib.crc32(body))


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


class _Signer:
    """SigV4 for the opening request, then the chained per-event signature of each frame."""

    def __init__(self, env: dict, region: str):
        self.access = env["AWS_ACCESS_KEY_ID"]
        self.secret = env["AWS_SECRET_ACCESS_KEY"]
        self.token = env.get("AWS_SESSION_TOKEN")
        self.region = region
        self.prior = ""

    def _key(self, day: str) -> bytes:
        k = _hmac(("AWS4" + self.secret).encode(), day)
        k = _hmac(k, self.region)
        k = _hmac(k, _SIGNING)
        return _hmac(k, "aws4_request")

    def request_headers(self, host: str, path: str) -> list[tuple[str, str]]:
        now = datetime.datetime.now(datetime.timezone.utc)
        stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        signed = {
            "content-type": "application/vnd.amazon.eventstream",
            "host": host,
            "x-amz-content-sha256": "STREAMING-AWS4-HMAC-SHA256-EVENTS",
            "x-amz-date": stamp,
        }
        if self.token:
            signed["x-amz-security-token"] = self.token
        names = sorted(signed)
        canonical = "\n".join(
            ["POST", quote(path, safe="/-_.~"), ""]
            + [f"{n}:{signed[n]}" for n in names]
            + ["", ";".join(names), "STREAMING-AWS4-HMAC-SHA256-EVENTS"]
        )
        scope = f"{day}/{self.region}/{_SIGNING}/aws4_request"
        to_sign = "\n".join(
            ["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()]
        )
        self.prior = hmac.new(self._key(day), to_sign.encode(), hashlib.sha256).hexdigest()
        auth = (
            f"AWS4-HMAC-SHA256 Credential={self.access}/{scope}, "
            f"SignedHeaders={';'.join(names)}, Signature={self.prior}"
        )
        return [(n, signed[n]) for n in names] + [("authorization", auth)]

    def wrap(self, payload: bytes) -> bytes:
        now = datetime.datetime.now(datetime.timezone.utc)
        stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        date_header = _hdr_time(":date", int(now.timestamp()) * 1000)
        scope = f"{day}/{self.region}/{_SIGNING}/aws4_request"
        to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256-PAYLOAD",
                stamp,
                scope,
                self.prior,
                hashlib.sha256(date_header).hexdigest(),
                hashlib.sha256(payload).hexdigest(),
            ]
        )
        signature = hmac.new(self._key(day), to_sign.encode(), hashlib.sha256).digest()
        self.prior = signature.hex()
        return _frame(date_header + _hdr_bytes(":chunk-signature", signature), payload)


def _input_event(event: dict) -> bytes:
    headers = (
        _hdr_string(":event-type", "chunk")
        + _hdr_string(":content-type", "application/json")
        + _hdr_string(":message-type", "event")
    )
    body = json.dumps({"bytes": base64.b64encode(json.dumps({"event": event}).encode()).decode()})
    return _frame(headers, body.encode())


class _Session:
    """One HTTP/2 InvokeModelWithBidirectionalStream exchange, read frame by frame."""

    def __init__(self, ctx, model_id: str):
        from awscrt import http
        from awscrt import io as crt_io

        url = urlsplit(ctx.service_url(f"https://bedrock-runtime.{ctx.region}.amazonaws.com"))
        secure = url.scheme == "https"
        port = url.port or (443 if secure else 80)
        host = url.netloc
        path = f"/model/{model_id}/invoke-with-bidirectional-stream"
        self.signer = _Signer(ctx.subprocess_env(), ctx.region)
        self.frames: queue.Queue = queue.Queue()
        self.status: list[int] = []
        self._buffer = EventStreamBuffer()
        self.headers: dict = {}
        self.error_body = b""
        self.decode_error: Exception | None = None
        tls = None
        if secure:
            opts = crt_io.TlsContextOptions()
            verify = ctx.http_verify
            if isinstance(verify, str):
                opts.override_default_trust_store_from_path(None, verify)
            elif verify is False:
                opts.verify_peer = False
            tls = crt_io.ClientTlsContext(opts).new_connection_options()
            tls.set_server_name(url.hostname)
            tls.set_alpn_list(["h2"])
        elg = crt_io.EventLoopGroup(1)
        bootstrap = crt_io.ClientBootstrap(elg, crt_io.DefaultHostResolver(elg))
        self.conn = http.Http2ClientConnection.new(
            host_name=url.hostname, port=port, bootstrap=bootstrap, tls_connection_options=tls
        ).result(30)
        request = http.HttpRequest(
            "POST", path, http.HttpHeaders(self.signer.request_headers(host, path))
        )
        self.stream = self.conn.request(
            request, on_response=self._on_response, on_body=self._on_body, manual_write=True
        )
        self.stream.activate()

    def _on_response(self, status_code, headers, **_):
        self.status.append(status_code)
        self.headers = dict(headers)

    def _on_body(self, chunk, **_):
        if self.status != [200]:
            self.error_body += chunk
            return
        try:
            self._buffer.add_data(chunk)
            for message in self._buffer:
                self.frames.put((dict(message.headers), message.payload))
        except Exception as exc:  # surfaced by next_frame on the check's own thread
            self.decode_error = exc

    def send(self, event: dict) -> None:
        self.stream.write_data(io.BytesIO(self.signer.wrap(_input_event(event)))).result(15)

    def finish(self) -> None:
        self.stream.write_data(io.BytesIO(self.signer.wrap(b"")), end_stream=True).result(15)

    def next_frame(self, timeout_s: float):
        assert self.decode_error is None, f"undecodable event-stream frame: {self.decode_error!r}"
        try:
            return self.frames.get(timeout=timeout_s)
        except queue.Empty:
            return None

    def close(self) -> None:
        self.conn.close().result(15)


def _decode(headers: dict, payload: bytes):
    """(message-type, event-type, decoded event or error body)."""
    kind = headers.get(":message-type")
    if kind == "event" and headers.get(":event-type") == "chunk":
        inner = json.loads(base64.b64decode(json.loads(payload)["bytes"]))
        return kind, "chunk", inner
    return kind, headers.get(":event-type") or headers.get(":exception-type"), payload.decode(
        "utf-8", "replace"
    )


_AUDIO_FORMAT = {
    "mediaType": "audio/lpcm",
    "sampleRateHertz": 16000,
    "sampleSizeBits": 16,
    "channelCount": 1,
}


def _session_start() -> dict:
    return {
        "sessionStart": {
            "inferenceConfiguration": {"maxTokens": 256, "topP": 0.9, "temperature": 0.1}
        }
    }


def _prompt_start(prompt: str) -> dict:
    return {
        "promptStart": {
            "promptName": prompt,
            "textOutputConfiguration": {"mediaType": "text/plain"},
            "audioOutputConfiguration": dict(
                _AUDIO_FORMAT, voiceId="tiffany", encoding="base64", audioType="SPEECH"
            ),
        }
    }


def _text_block(prompt: str, name: str, role: str, text: str, interactive: bool) -> list[dict]:
    start = {
        "contentStart": {
            "promptName": prompt,
            "contentName": name,
            "type": "TEXT",
            "interactive": interactive,
            "role": role,
            "textInputConfiguration": {"mediaType": "text/plain"},
        }
    }
    body = {"textInput": {"promptName": prompt, "contentName": name, "content": text}}
    end = {"contentEnd": {"promptName": prompt, "contentName": name}}
    return [start, body, end]


def _chunk_event(frame) -> tuple[str, dict]:
    """The (name, body) of a chunk frame; any other frame fails, quoting it."""
    kind, etype, body = _decode(*frame)
    assert (kind, etype) == ("event", "chunk"), (
        f"expected a chunk event frame, got message-type {kind!r} type {etype!r}: {body!r}"
    )
    event = body.get("event")
    assert isinstance(event, dict) and len(event) == 1, (
        f"a chunk payload must decode to {{'event': {{<one name>: ...}}}}, got {body!r}"
    )
    ((name, value),) = event.items()
    return name, value
@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A text turn on a bidirectional stream is answered only through chunk events: one completion
    bracketing an assistant text block and its audio, tagged with the caller's prompt name.

    Reference: https://docs.aws.amazon.com/nova/latest/nova2-userguide/sonic-input-events.html
    """
    prompt = f"turn-{uuid.uuid4()}"
    session = _Session(ctx, _SONIC)
    ctx.on_cleanup(session.close)
    session.send(_session_start())
    session.send(_prompt_start(prompt))
    for event in _text_block(prompt, "rules", "SYSTEM", "Reply in one short sentence.", False):
        session.send(event)
    for event in _text_block(prompt, "question", "USER", "Name one planet of the solar system.", True):
        session.send(event)
    session.send(
        {
            "contentStart": {
                "promptName": prompt,
                "contentName": "mic",
                "type": "AUDIO",
                "interactive": True,
                "role": "USER",
                "audioInputConfiguration": dict(_AUDIO_FORMAT, audioType="SPEECH", encoding="base64"),
            }
        }
    )
    quiet = base64.b64encode(bytes(1024)).decode()
    for _ in range(30):
        session.send({"audioInput": {"promptName": prompt, "contentName": "mic", "content": quiet}})
        time.sleep(0.032)  # paces the frames like a live microphone

    events: list[tuple[str, dict]] = []
    deadline = time.monotonic() + 120
    # The answer is complete once its audio block ends the turn; completionEnd follows the close.
    while not (
        events
        and events[-1][0] == "contentEnd"
        and events[-1][1].get("type") == "AUDIO"
        and events[-1][1].get("stopReason") == "END_TURN"
    ):
        assert time.monotonic() < deadline, (
            f"no END_TURN audio block within the turn's budget; events: {[n for n, _ in events]!r}"
        )
        frame = session.next_frame(30)
        assert frame is not None, (
            f"the stream went quiet before the answer ended; events: {[n for n, _ in events]!r}"
        )
        events.append(_chunk_event(frame))

    session.send({"contentEnd": {"promptName": prompt, "contentName": "mic"}})
    session.send({"promptEnd": {"promptName": prompt}})
    session.send({"sessionEnd": {}})
    session.finish()
    status = session.stream.completion_future.result(60)
    assert status == 200, f"the closed stream completed with HTTP status {status!r}; expected 200"
    while (frame := session.next_frame(2)) is not None:
        events.append(_chunk_event(frame))
    assert events[-1][0] == "completionEnd", (
        f"the closed stream's last event was {events[-1][0]!r}; expected completionEnd"
    )
    assert session.headers.get("content-type") == "application/vnd.amazon.eventstream", (
        f"response content-type {session.headers.get('content-type')!r}"
    )

    names = [n for n, _ in events]
    for name, body in events:
        if "promptName" in body:
            assert body["promptName"] == prompt, (
                f"{name} carried promptName {body['promptName']!r}; expected the caller's {prompt!r}"
            )
    starts = [b for n, b in events if n == "completionStart"]
    ends = [b for n, b in events if n == "completionEnd"]
    assert len(starts) == 1 and len(ends) == 1, f"completion events: {names!r}"
    assert starts[0]["promptName"] == prompt, f"completionStart {starts[0]!r}"
    assert ends[0]["completionId"] == starts[0]["completionId"], (
        f"completionEnd id {ends[0]['completionId']!r} != completionStart id "
        f"{starts[0]['completionId']!r}"
    )
    assert ends[0]["stopReason"] == "END_TURN", f"completionEnd stopReason {ends[0]['stopReason']!r}"
    first, last = names.index("completionStart"), names.index("completionEnd")
    inner = [n for n in names[first + 1 : last] if n != "usageEvent"]
    assert inner and all(
        n in ("contentStart", "textOutput", "audioOutput", "contentEnd") for n in inner
    ), f"events between completionStart and completionEnd: {inner!r}"

    blocks: dict[str, dict] = {}
    texts: dict[str, str] = {}
    audio: dict[str, int] = {}
    for name, body in events[first + 1 : last]:
        if name == "contentStart":
            blocks[body["contentId"]] = body
        elif name in ("textOutput", "audioOutput"):
            owner = blocks.get(body["contentId"])
            assert owner is not None, f"{name} names contentId with no open contentStart: {body!r}"
            if name == "textOutput":
                assert owner["type"] == "TEXT", f"textOutput inside a {owner['type']!r} block"
                texts[body["contentId"]] = texts.get(body["contentId"], "") + body["content"]
            else:
                assert owner["type"] == "AUDIO", f"audioOutput inside a {owner['type']!r} block"
                pcm = base64.b64decode(body["content"], validate=True)
                assert len(pcm) % 2 == 0, f"16-bit PCM chunk of odd length {len(pcm)}"
                audio[body["contentId"]] = audio.get(body["contentId"], 0) + len(pcm)
    assistant_text = [
        t for cid, t in texts.items() if blocks[cid]["role"] == "ASSISTANT" and t.strip()
    ]
    assert assistant_text, f"no non-empty ASSISTANT text block; blocks: {list(blocks.values())!r}"
    assert any(n > 0 for n in audio.values()), f"no assistant audio bytes; audio: {audio!r}"

    previous = 0
    for name, body in events:
        if name != "usageEvent":
            continue
        assert body["totalTokens"] == body["totalInputTokens"] + body["totalOutputTokens"], (
            f"usageEvent totals do not add up: {body!r}"
        )
        assert body["totalTokens"] >= previous, (
            f"usageEvent totalTokens fell from {previous} to {body['totalTokens']}"
        )
        previous = body["totalTokens"]
    assert previous > 0, f"no usageEvent reported tokens; events: {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
