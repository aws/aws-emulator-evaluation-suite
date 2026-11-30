"""speech-synthesis-stream-json-output-format-rejected."""

from __future__ import annotations

import json
import subprocess
import sys

from behavioral_harness import tags

CHECK = "speech-synthesis-stream-json-output-format-rejected"
GROUP = "overly-permissive"
SERVICES = ["polly"]

_TEXT = "Speech marks are not part of a live stream."

# HTTP/2 client for the bidirectional event stream: SigV4 on the request, a chained signature
# on every input event, and the response event stream decoded into a JSON summary.
_STREAM_CLIENT = r"""
import datetime, hashlib, hmac, io as _io, json, struct, sys, zlib
from urllib.parse import urlsplit
from awscrt import auth, http, io

url, region, engine, voice, fmt, text, ca_filepath = sys.argv[1:8]
parts = urlsplit(url)
host = parts.hostname
port = parts.port or (443 if parts.scheme == "https" else 80)

def hdr(name, kind, value):
    raw = name.encode()
    out = bytes([len(raw)]) + raw + bytes([kind])
    if kind == 7 or kind == 6:
        data = value.encode() if isinstance(value, str) else value
        return out + struct.pack(">H", len(data)) + data
    return out + struct.pack(">q", value)

def frame(headers, payload):
    total = 16 + len(headers) + len(payload)
    prelude = struct.pack(">II", total, len(headers))
    head = prelude + struct.pack(">I", zlib.crc32(prelude)) + headers + payload
    return head + struct.pack(">I", zlib.crc32(head))

def unframe(buf):
    msgs, at = [], 0
    while at + 12 <= len(buf):
        total, hlen = struct.unpack(">II", buf[at:at + 8])
        if at + total > len(buf):
            break
        raw = buf[at + 12:at + 12 + hlen]
        payload = buf[at + 12 + hlen:at + total - 4]
        heads, i = {}, 0
        while i < len(raw):
            n = raw[i]; name = raw[i + 1:i + 1 + n].decode(); kind = raw[i + 1 + n]; i += 2 + n
            if kind == 7 or kind == 6:
                ln = struct.unpack(">H", raw[i:i + 2])[0]; val = raw[i + 2:i + 2 + ln]; i += 2 + ln
                heads[name] = val.decode() if kind == 7 else val
            elif kind == 8:
                heads[name] = struct.unpack(">q", raw[i:i + 8])[0]; i += 8
            elif kind == 0 or kind == 1:
                heads[name] = kind == 0
            else:
                raise SystemExit(f"unexpected header type {kind}")
        msgs.append((heads, payload))
        at += total
    return msgs, buf[at:]

provider = auth.AwsCredentialsProvider.new_environment()
creds = provider.get_credentials().result(10)
request = http.HttpRequest("POST", "/v1/synthesisStream", http.HttpHeaders([
    ("host", host if port in (80, 443) else f"{host}:{port}"),
    ("content-type", "application/vnd.amazon.eventstream"),
    ("x-amzn-engine", engine), ("x-amzn-voiceid", voice), ("x-amzn-outputformat", fmt),
]))
config = auth.AwsSigningConfig(
    algorithm=auth.AwsSigningAlgorithm.V4,
    signature_type=auth.AwsSignatureType.HTTP_REQUEST_HEADERS,
    credentials_provider=provider, region=region, service="polly",
    signed_body_value="STREAMING-AWS4-HMAC-SHA256-EVENTS",
    signed_body_header_type=auth.AwsSignedBodyHeaderType.X_AMZ_CONTENT_SHA_256,
)
request = auth.aws_sign_request(request, config).result(10)
prior = request.headers.get("authorization").rsplit("Signature=", 1)[1].strip()

def key_for(day):
    k = hmac.new(("AWS4" + creds.secret_access_key).encode(), day.encode(), hashlib.sha256).digest()
    for part in (region, "polly", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    return k

def signed(inner):
    global prior
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    date_header = hdr(":date", 8, int(now.timestamp() * 1000))
    to_sign = "\n".join([
        "AWS4-HMAC-SHA256-PAYLOAD", stamp, f"{day}/{region}/polly/aws4_request", prior,
        hashlib.sha256(date_header).hexdigest(), hashlib.sha256(inner).hexdigest(),
    ])
    sig = hmac.new(key_for(day), to_sign.encode(), hashlib.sha256).hexdigest()
    prior = sig
    return frame(date_header + hdr(":chunk-signature", 6, bytes.fromhex(sig)), inner)

def event(kind, body):
    heads = hdr(":message-type", 7, "event") + hdr(":event-type", 7, kind) + hdr(
        ":content-type", 7, "application/json")
    return frame(heads, json.dumps(body).encode())

elg = io.EventLoopGroup(1)
bootstrap = io.ClientBootstrap(elg, io.DefaultHostResolver(elg))
tls = None
if parts.scheme == "https":
    opts = io.TlsContextOptions()
    opts.alpn_list = ["h2"]
    if ca_filepath:
        opts.override_default_trust_store_from_path(ca_filepath=ca_filepath)
    tls = io.ClientTlsContext(opts).new_connection_options()
    tls.set_server_name(host)
conn = http.Http2ClientConnection.new(
    host_name=host, port=port, bootstrap=bootstrap, tls_connection_options=tls).result(20)
answer = {"status": None, "headers": {}}
body = bytearray()

def on_response(status_code, headers, **_kw):
    answer["status"] = status_code
    answer["headers"].update({k.lower(): v for k, v in headers})

def on_body(chunk, **_kw):
    body.extend(chunk)

stream = conn.request(request, on_response=on_response, on_body=on_body, manual_write=True)
stream.activate()
write_error = None
try:
    stream.write_data(_io.BytesIO(signed(event("TextEvent", {"Text": text}))), False).result(20)
    stream.write_data(_io.BytesIO(signed(event("CloseStreamEvent", {}))), False).result(20)
    stream.write_data(_io.BytesIO(signed(b"")), True).result(20)
except Exception as exc:
    write_error = type(exc).__name__
stream.completion_future.result(60)
conn.close().result(10)

summary = {"status": answer["status"], "errortype": answer["headers"].get("x-amzn-errortype"),
           "write_error": write_error, "events": [], "audio_bytes": 0, "audio_head": "",
           "closed": None, "message": None}
if answer["status"] == 200:
    msgs, rest = unframe(bytes(body))
    summary["trailing_bytes"] = len(rest)
    audio = bytearray()
    for heads, payload in msgs:
        kind = heads.get(":event-type") or heads.get(":exception-type")
        summary["events"].append([heads.get(":message-type"), kind])
        if kind == "AudioEvent":
            audio.extend(payload)
        elif kind == "StreamClosedEvent":
            summary["closed"] = json.loads(payload or b"{}")
        elif heads.get(":message-type") == "exception":
            summary["message"] = json.loads(payload or b"{}").get("Message") or json.loads(
                payload or b"{}").get("message")
    summary["audio_bytes"] = len(audio)
    summary["audio_head"] = bytes(audio[:3]).hex()
else:
    try:
        parsed = json.loads(bytes(body) or b"{}")
    except ValueError:
        parsed = {"raw": bytes(body)[:300].decode("utf-8", "replace")}
    summary["message"] = parsed.get("message") or parsed.get("Message")
    summary["body"] = parsed
print(json.dumps(summary))
"""


def _open_stream(ctx, voice: str, fmt: str) -> dict:
    """Stream ``_TEXT`` on the generative engine in ``fmt``; the decoded answer as a dict."""
    # A custom CA bundle the target needs; awscrt does not read it from the environment.
    ca = ctx.http_verify if isinstance(ctx.http_verify, str) else ""
    url = ctx.service_url(f"https://polly.{ctx.region}.amazonaws.com")
    done = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            _STREAM_CLIENT,
            url,
            ctx.region,
            "generative",
            voice,
            fmt,
            _TEXT,
            ca,
        ],
        env=ctx.subprocess_env(),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert done.returncode == 0, f"stream client exited {done.returncode}: {done.stderr[-800:]}"
    return json.loads(done.stdout.strip().splitlines()[-1])


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """StartSpeechSynthesisStream refuses json, the speech-marks format, before any event, while
    ogg_opus on the same voice streams Ogg pages and closes reporting the characters billed.

    Reference: https://docs.aws.amazon.com/polly/latest/APIReference/API_StartSpeechSynthesisStream.html
    """
    polly = ctx.client("polly")
    voices = polly.describe_voices(Engine="generative", LanguageCode="en-US")["Voices"]
    names = sorted(v["Id"] for v in voices)
    assert "Ruth" in names, f"en-US generative voices: {names!r}"

    opus = _open_stream(ctx, "Ruth", "ogg_opus")
    assert opus["status"] == 200, f"the ogg_opus stream answered {opus!r}"
    seen = [k for _, k in opus["events"]]
    assert "AudioEvent" in seen and seen[-1] == "StreamClosedEvent", f"events: {seen!r}"
    assert opus["closed"] == {"RequestCharacters": len(_TEXT)}, (
        f"StreamClosedEvent was {opus['closed']!r}; {len(_TEXT)} characters were sent"
    )
    assert bytes.fromhex(opus["audio_head"]) == b"Ogg", (
        f"{opus['audio_bytes']} audio bytes that do not open as an Ogg page: {opus['audio_head']!r}"
    )

    marks = _open_stream(ctx, "Ruth", "json")
    got = (marks["status"], (marks["errortype"] or "").split(":")[0])
    assert got == (400, "ValidationException"), f"json stream: {marks!r}"
    opening = (
        "Value 'json' at 'outputFormat' failed to satisfy constraint: Member must satisfy enum"
    )
    message = marks["message"] or ""
    assert message.startswith(opening), f"the refusal message was {message!r}"
    body = marks["body"]
    assert isinstance(body, dict) and body.get("message") == message, (
        f"the refusal body does not repeat the message: {body!r}"
    )
    assert (body.get("reason"), body.get("fields")) == (
        "fieldValidationFailed",
        [{"name": "OutputFormat", "message": "Invalid output format: json"}],
    ), f"the refusal body was {body!r}"
    assert marks["events"] == [] and marks["audio_bytes"] == 0, f"refused stream carried {marks!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
