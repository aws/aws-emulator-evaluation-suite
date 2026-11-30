"""bidirectional-stream-unserved-model-rejected-before-stream-opens."""
from __future__ import annotations

import json
import struct
import threading
import zlib
from urllib.parse import quote, urlsplit

from awscrt import http as crt_http
from awscrt import io as crt_io
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

from behavioral_harness import tags

CHECK = "bidirectional-stream-unserved-model-rejected-before-stream-opens"
GROUP = "streaming-rejections"
SERVICES = ["bedrock-runtime"]

#: A speech-to-speech model that serves the bidirectional stream on demand.
_SPEECH_MODEL = "amazon.nova-2-sonic-v1:0"
#: An active text model, which serves Converse and InvokeModel but no bidirectional stream.
_TEXT_MODEL = "amazon.nova-lite-v1:0"
#: A model past its end of life.
_RETIRED_MODEL = "anthropic.claude-v2"  # eol-subject: the retired model is the refused input
_INVALID_MODEL_MESSAGE = "The provided model identifier is invalid."
_EMPTY_SESSION_MESSAGE = "Invalid input request, please fix your input and try again."
_EVENTSTREAM = "application/vnd.amazon.eventstream"
_WAIT_S = 30


def _decode_frames(raw: bytes) -> list[tuple[dict, bytes]]:
    """Split an event-stream body into (headers, payload) frames, checking both CRCs."""
    frames = []
    pos = 0
    while pos < len(raw):
        total, headers_len, prelude_crc = struct.unpack(">III", raw[pos:pos + 12])
        assert zlib.crc32(raw[pos:pos + 8]) == prelude_crc, f"bad prelude CRC at offset {pos}"
        frame = raw[pos:pos + total]
        assert len(frame) == total, f"truncated frame at {pos}: {len(frame)} of {total} bytes"
        (message_crc,) = struct.unpack(">I", frame[-4:])
        assert zlib.crc32(frame[:-4]) == message_crc, f"bad message CRC at offset {pos}"
        headers: dict = {}
        cur, end = 12, 12 + headers_len
        while cur < end:
            name_len = frame[cur]
            name = frame[cur + 1:cur + 1 + name_len].decode()
            cur += 1 + name_len
            value_type = frame[cur]
            assert value_type == 7, f"header {name!r} has non-string type {value_type}"
            (value_len,) = struct.unpack(">H", frame[cur + 1:cur + 3])
            headers[name] = frame[cur + 3:cur + 3 + value_len].decode()
            cur += 3 + value_len
        frames.append((headers, frame[end:-4]))
        pos += total
    return frames


def _open_session(ctx, model_id: str) -> dict:
    """Open a signed HTTP/2 bidirectional stream, send no events, and collect the whole answer."""
    rt = ctx.client("bedrock-runtime")
    base = ctx.service_url(f"https://bedrock-runtime.{ctx.region}.amazonaws.com")
    parts = urlsplit(base)
    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    authority = host if parts.port is None else f"{host}:{parts.port}"
    path = f"/model/{quote(model_id, safe='')}/invoke-with-bidirectional-stream"

    signed = AWSRequest(method="POST", url=base + path, headers={"Content-Type": _EVENTSTREAM})
    frozen = rt._request_signer._credentials.get_frozen_credentials()
    SigV4Auth(frozen, rt.meta.service_model.signing_name, ctx.region).add_auth(signed)
    header_list = [("host", authority)] + [
        (k.lower(), v) for k, v in signed.headers.items() if k.lower() != "host"
    ]

    loop = crt_io.EventLoopGroup(1)
    bootstrap = crt_io.ClientBootstrap(loop, crt_io.DefaultHostResolver(loop))
    tls = None
    if parts.scheme == "https":
        opts = crt_io.TlsContextOptions()
        opts.alpn_list = ["h2"]
        if ctx.http_verify is False:
            opts.verify_peer = False
        elif isinstance(ctx.http_verify, str):
            opts.override_default_trust_store_from_path(ca_filepath=ctx.http_verify)
        tls = crt_io.ClientTlsContext(opts).new_connection_options()
        tls.set_server_name(host)
    conn = crt_http.Http2ClientConnection.new(
        host, port, bootstrap, tls_connection_options=tls
    ).result(_WAIT_S)
    answer: dict = {"status": None, "headers": {}, "body": b""}
    lock = threading.Lock()

    def on_response(http_stream, status_code, headers, **kwargs):
        answer["status"] = status_code
        answer["headers"] = {k.lower(): v for k, v in headers}

    def on_body(http_stream, chunk, **kwargs):
        with lock:
            answer["body"] += bytes(chunk)

    try:
        request = crt_http.HttpRequest("POST", path, crt_http.HttpHeaders(header_list))
        stream = conn.request(request, on_response, on_body, manual_write=True)
        stream.activate()
        stream.write_data(None, end_stream=True)
        stream.completion_future.result(_WAIT_S)
    finally:
        conn.close().result(_WAIT_S)
    return answer


@tags(
    "axis:rejection",
    "cap:c6",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """The bidirectional stream refuses a model it does not serve, retired or active (one Converse
    answers), with a plain 400 ValidationException before any stream opens; a speech model opens
    the event stream and reports a session that sent no input as an in-stream validationException.
    """
    control = _open_session(ctx, _SPEECH_MODEL)
    assert control["status"] == 200, (
        f"the speech model should open the stream with 200, got {control['status']!r}: "
        f"{control['body'][:300]!r}"
    )
    opened_type = control["headers"].get("content-type")
    assert opened_type == _EVENTSTREAM, (
        f"the opened stream should be {_EVENTSTREAM}, got {opened_type!r}"
    )
    frames = _decode_frames(control["body"])
    kinds = [(h.get(":message-type"), h.get(":exception-type")) for h, _ in frames]
    assert kinds == [("exception", "validationException")], (
        f"a session that sent no input should end in one validationException frame, got {kinds!r}"
    )
    in_stream = json.loads(frames[0][1])
    assert in_stream == {"message": _EMPTY_SESSION_MESSAGE}, (
        f"in-stream exception payload was {in_stream!r}"
    )

    rt = ctx.client("bedrock-runtime")
    served = rt.converse(
        modelId=_TEXT_MODEL,
        messages=[{"role": "user", "content": [{"text": "Reply with one word."}]}],
        inferenceConfig={"maxTokens": 8},
    )
    stop, usage = served["stopReason"], served["usage"]
    assert stop in ("end_turn", "max_tokens") and usage["outputTokens"] > 0, (
        f"{_TEXT_MODEL} should answer Converse, got stopReason {served.get('stopReason')!r} "
        f"and usage {served.get('usage')!r}"
    )

    for model_id in (_TEXT_MODEL, _RETIRED_MODEL):
        refused = _open_session(ctx, model_id)
        assert refused["status"] == 400, (
            f"{model_id} on the bidirectional stream should be refused with 400, got "
            f"{refused['status']!r}: {refused['body'][:300]!r}"
        )
        error_type = refused["headers"].get("x-amzn-errortype", "").split(":", 1)[0]
        ctype = refused["headers"].get("content-type")
        assert ctype == "application/json", (
            f"the refusal of {model_id} should be plain JSON, never an event stream; got {ctype!r}"
        )
        body = json.loads(refused["body"])
        assert (error_type, body) == ("ValidationException", {"message": _INVALID_MODEL_MESSAGE}), (
            f"{model_id} refused as {error_type!r} with {body!r}"
        )

    again = _open_session(ctx, _SPEECH_MODEL)
    assert again["status"] == 200 and _decode_frames(again["body"])[0][0].get(
        ":exception-type"
    ) == "validationException", (
        f"after the refusals the speech model should still open its stream, got "
        f"{again['status']!r}: {again['body'][:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
