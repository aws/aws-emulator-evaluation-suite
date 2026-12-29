"""synthesis-stream-input-ended-without-close-stream-event-rejected."""
from __future__ import annotations

import datetime
import hashlib
import hmac
import io
import json
import struct
import threading
import time
import urllib.parse
import zlib

from awscrt import http as crt_http
from awscrt import io as crt_io
from botocore.credentials import Credentials
from botocore.eventstream import EventStreamBuffer

from behavioral_harness import tags

CHECK = "synthesis-stream-input-ended-without-close-stream-event-rejected"
GROUP = "bidirectional-stream"
SERVICES = ["polly"]

_PATH = "/v1/synthesisStream"
_EVENTS_SHA = "STREAMING-AWS4-HMAC-SHA256-EVENTS"
_SETTINGS = {
    "x-amzn-engine": "generative",
    "x-amzn-voiceid": "Joanna",
    "x-amzn-outputformat": "pcm",
    "x-amzn-samplerate": "16000",
}


def _header(name: str, value) -> bytes:
    """One event-stream header: string (7), bytes (6) or timestamp (8)."""
    label = name.encode()
    if isinstance(value, bytes):
        return bytes([len(label)]) + label + b"\x06" + struct.pack("!H", len(value)) + value
    if isinstance(value, int):
        return bytes([len(label)]) + label + b"\x08" + struct.pack("!q", value)
    text = value.encode()
    return bytes([len(label)]) + label + b"\x07" + struct.pack("!H", len(text)) + text


def _message(headers: list, payload: bytes) -> bytes:
    block = b"".join(_header(n, v) for n, v in headers)
    prelude = struct.pack("!II", 16 + len(block) + len(payload), len(block))
    body = prelude + struct.pack("!I", zlib.crc32(prelude)) + block + payload
    return body + struct.pack("!I", zlib.crc32(body))


def _text_event(text: str, text_type: str = "text") -> bytes:
    payload = json.dumps({"Text": text, "TextType": text_type}).encode()
    return _message(
        [(":message-type", "event"), (":event-type", "TextEvent"),
         (":content-type", "application/json")],
        payload,
    )


def _close_event() -> bytes:
    return _message([(":message-type", "event"), (":event-type", "CloseStreamEvent")], b"")


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def _tls_options(ctx, host: str):
    opts = crt_io.TlsContextOptions()
    if isinstance(ctx.http_verify, str):
        opts.override_default_trust_store_from_path(None, ctx.http_verify)
    elif ctx.http_verify is False:
        opts.verify_peer = False
    opts.alpn_list = ["h2"]
    tls = crt_io.ClientTlsContext(opts).new_connection_options()
    tls.set_server_name(host)
    return tls


def _synthesis_stream(ctx, events: list, *, end_input: bool = True) -> dict:
    """Open one signed HTTP/2 synthesis stream, write ``events``, and collect every output message.

    With ``end_input`` false the input side stays open and the read ends at the first exception.
    """
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    url = urllib.parse.urlsplit(ctx.service_url(f"https://polly.{ctx.region}.amazonaws.com"))
    secure = url.scheme == "https"
    port = url.port or (443 if secure else 80)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    scope = f"{stamp[:8]}/{ctx.region}/polly/aws4_request"
    headers = {
        "host": url.hostname if url.port is None else f"{url.hostname}:{port}",
        "content-type": "application/vnd.amazon.eventstream",
        "x-amz-content-sha256": _EVENTS_SHA,
        "x-amz-date": stamp,
        **_SETTINGS,
    }
    if creds.token:
        headers["x-amz-security-token"] = creds.token
    signed = sorted(headers)
    canonical = "\n".join([
        "POST", _PATH, "", "".join(f"{n}:{headers[n]}\n" for n in signed), ";".join(signed),
        _EVENTS_SHA,
    ])
    key = _hmac(("AWS4" + creds.secret_key).encode(), stamp[:8])
    for part in (ctx.region, "polly", "aws4_request"):
        key = _hmac(key, part)
    previous = _hmac(key, "\n".join([
        "AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest(),
    ])).hex()
    headers["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={creds.access_key}/{scope}, "
        f"SignedHeaders={';'.join(signed)}, Signature={previous}"
    )

    left = ctx.time_left()
    left = 300.0 if left is None else left
    wait_s = max(10.0, min(60.0, left - 30.0))
    tls = _tls_options(ctx, url.hostname) if secure else None
    conn = crt_http.Http2ClientConnection.new(
        url.hostname, port, tls_connection_options=tls).result(wait_s)
    reply = {"status": None, "content_type": None, "body": b"", "messages": []}
    decoder = EventStreamBuffer()
    lock = threading.Lock()

    def on_response(http_stream, status_code, headers, **kwargs):
        reply["status"] = status_code
        reply["content_type"] = dict((n.lower(), v) for n, v in headers).get("content-type")

    def on_body(http_stream, chunk, **kwargs):
        with lock:
            if reply["content_type"] != "application/vnd.amazon.eventstream":
                reply["body"] += bytes(chunk)
                return
            decoder.add_data(bytes(chunk))
            for msg in decoder:
                meta = dict(msg.headers)
                reply["messages"].append({
                    "kind": meta.get(":message-type"),
                    "type": meta.get(":event-type") or meta.get(":exception-type"),
                    "payload": bytes(msg.payload),
                })

    request = crt_http.HttpRequest("POST", _PATH, crt_http.HttpHeaders(list(headers.items())))
    stream = conn.request(request, on_response, on_body, manual_write=True)
    stream.activate()
    try:
        # The input side ends with one signed frame whose payload is empty.
        for inner in [*events, b""] if end_input else list(events):
            millis = int(time.time() * 1000)
            when = datetime.datetime.fromtimestamp(millis / 1000, datetime.timezone.utc)
            date_header = _header(":date", millis)
            signature = _hmac(key, "\n".join([
                "AWS4-HMAC-SHA256-PAYLOAD", when.strftime("%Y%m%dT%H%M%SZ"), scope, previous,
                hashlib.sha256(date_header).hexdigest(), hashlib.sha256(inner).hexdigest(),
            ]))
            previous = signature.hex()
            frame = _message([(":date", millis), (":chunk-signature", signature)], inner)
            stream.write_data(io.BytesIO(frame), end_stream=not inner).result(wait_s)
        if end_input:
            stream.completion_future.result(wait_s)
        else:
            deadline = time.monotonic() + wait_s
            while not any(m["kind"] == "exception" for m in reply["messages"]):
                assert time.monotonic() < deadline, (
                    f"no exception message within {wait_s:.0f} s; got {_kinds(reply)!r}"
                )
                time.sleep(0.5)
    finally:
        conn.close().result(wait_s)
    return reply


def _kinds(reply: dict) -> list:
    """The output message types in arrival order, each run of AudioEvents collapsed to one."""
    seen = []
    for msg in reply["messages"]:
        if not seen or seen[-1] != msg["type"] or msg["type"] != "AudioEvent":
            seen.append(msg["type"])
    return seen


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Ending the input side without a CloseStreamEvent ends the output with a ValidationException
    instead of a StreamClosedEvent; the same text followed by CloseStreamEvent closes normally.

    Reference: https://docs.aws.amazon.com/polly/latest/dg/bidirectional-streaming-lifecycle.html
    """
    text = "Every stream should be closed explicitly."

    control = _synthesis_stream(ctx, [_text_event(text), _close_event()])
    assert control["status"] == 200, f"control opened with {control['status']!r}"
    kinds = _kinds(control)
    assert kinds == ["AudioEvent", "StreamClosedEvent"], f"control stream answered {kinds!r}"
    billed = json.loads(control["messages"][-1]["payload"])
    assert billed == {"RequestCharacters": len(text)}, f"control StreamClosedEvent was {billed!r}"

    refused = _synthesis_stream(ctx, [_text_event(text)])
    assert refused["status"] == 200, f"the stream opened with {refused['status']!r}"
    exceptions = [m for m in refused["messages"] if m["kind"] == "exception"]
    assert [m["type"] for m in exceptions] == ["ValidationException"], (
        f"expected one ValidationException, got {_kinds(refused)!r}"
    )
    got = json.loads(exceptions[0]["payload"])
    expected = {"message": "Did not send CloseStreamEvent before closing input stream",
                "reason": "other"}
    assert got == expected, f"unexpected ValidationException payload {got!r}"
    assert refused["messages"][-1] is exceptions[0], (
        f"the ValidationException was not the last message: {_kinds(refused)!r}"
    )
    assert "StreamClosedEvent" not in _kinds(refused), (
        f"an input ended without CloseStreamEvent still closed normally: {_kinds(refused)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
