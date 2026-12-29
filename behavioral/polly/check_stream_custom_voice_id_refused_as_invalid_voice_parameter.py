"""stream-custom-voice-id-refused-as-invalid-voice-parameter."""

from __future__ import annotations

import json
import subprocess
import sys

from behavioral_harness import tags

CHECK = "stream-custom-voice-id-refused-as-invalid-voice-parameter"
GROUP = "overly-permissive"
SERVICES = ["polly"]

_SENTENCE = "Four quiet owls watched the harbor."

# Runs in its own interpreter: opens one HTTP/2 synthesis stream, sends a signed TextEvent and a
# signed CloseStreamEvent, ends the stream and prints the decoded answer as one JSON line.
_CLIENT = r"""
import binascii, datetime, hashlib, hmac, io, json, struct, sys
from urllib.parse import urlsplit
from awscrt import auth, http
from awscrt import io as crt_io

endpoint, region, voice, sentence, bundle = sys.argv[1:6]
where = urlsplit(endpoint)
port = where.port or (443 if where.scheme == "https" else 80)
authority = where.hostname if port in (80, 443) else f"{where.hostname}:{port}"


def header_bytes(pairs):
    out = b""
    for name, value in pairs:
        key = name.encode()
        if isinstance(value, int):
            out += bytes([len(key)]) + key + b"\x08" + struct.pack(">q", value)
        elif isinstance(value, bytes):
            out += bytes([len(key)]) + key + b"\x06" + struct.pack(">H", len(value)) + value
        else:
            raw = value.encode()
            out += bytes([len(key)]) + key + b"\x07" + struct.pack(">H", len(raw)) + raw
    return out


def message(headers, payload):
    size = 12 + len(headers) + len(payload) + 4
    lead = struct.pack(">II", size, len(headers))
    lead += struct.pack(">I", binascii.crc32(lead))
    body = lead + headers + payload
    return body + struct.pack(">I", binascii.crc32(body))


def parse_headers(raw):
    found, pos = {}, 0
    while pos < len(raw):
        width = raw[pos]
        name = raw[pos + 1:pos + 1 + width].decode()
        kind = raw[pos + 1 + width]
        pos += 2 + width
        if kind in (6, 7):
            (length,) = struct.unpack(">H", raw[pos:pos + 2])
            value = raw[pos + 2:pos + 2 + length]
            found[name] = value.decode() if kind == 7 else value.hex()
            pos += 2 + length
        elif kind == 8:
            (found[name],) = struct.unpack(">q", raw[pos:pos + 8])
            pos += 8
        elif kind in (0, 1):
            found[name] = kind == 0
        else:
            raise SystemExit(f"event header type {kind} is not decoded here")
    return found


def messages(buffer):
    pos = 0
    while pos + 12 <= len(buffer):
        size, head_len = struct.unpack(">II", buffer[pos:pos + 8])
        if pos + size > len(buffer):
            break
        start = pos + 12
        yield parse_headers(buffer[start:start + head_len]), buffer[start + head_len:pos + size - 4]
        pos += size


chain = auth.AwsCredentialsProvider.new_environment()
creds = chain.get_credentials().result(15)
request = http.HttpRequest("POST", "/v1/synthesisStream", http.HttpHeaders([
    ("host", authority),
    ("content-type", "application/vnd.amazon.eventstream"),
    ("x-amzn-engine", "generative"),
    ("x-amzn-voiceid", voice),
    ("x-amzn-outputformat", "mp3"),
]))
signing = auth.AwsSigningConfig(
    algorithm=auth.AwsSigningAlgorithm.V4,
    signature_type=auth.AwsSignatureType.HTTP_REQUEST_HEADERS,
    credentials_provider=chain,
    region=region,
    service="polly",
    signed_body_value="STREAMING-AWS4-HMAC-SHA256-EVENTS",
    signed_body_header_type=auth.AwsSignedBodyHeaderType.X_AMZ_CONTENT_SHA_256,
)
request = auth.aws_sign_request(request, signing).result(15)
chained = [request.headers.get("authorization").split("Signature=")[-1].strip()]


def derive(day):
    mac = ("AWS4" + creds.secret_access_key).encode()
    for step in (day, region, "polly", "aws4_request"):
        mac = hmac.new(mac, step.encode(), hashlib.sha256).digest()
    return mac


def sealed(inner):
    now = datetime.datetime.now(datetime.timezone.utc)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    date_part = header_bytes([(":date", int(now.timestamp()) * 1000)])
    text = "\n".join([
        "AWS4-HMAC-SHA256-PAYLOAD", stamp, f"{stamp[:8]}/{region}/polly/aws4_request",
        chained[-1], hashlib.sha256(date_part).hexdigest(), hashlib.sha256(inner).hexdigest(),
    ])
    sig = hmac.new(derive(stamp[:8]), text.encode(), hashlib.sha256).digest()
    chained.append(sig.hex())
    return message(date_part + header_bytes([(":chunk-signature", sig)]), inner)


def event(kind, payload):
    heads = header_bytes([
        (":message-type", "event"), (":event-type", kind), (":content-type", "application/json"),
    ])
    return message(heads, json.dumps(payload).encode())


loop = crt_io.EventLoopGroup(1)
boot = crt_io.ClientBootstrap(loop, crt_io.DefaultHostResolver(loop))
tls = None
if where.scheme == "https":
    options = crt_io.TlsContextOptions()
    options.alpn_list = ["h2"]
    if bundle:
        options.override_default_trust_store_from_path(ca_filepath=bundle)
    tls = crt_io.ClientTlsContext(options).new_connection_options()
    tls.set_server_name(where.hostname)
link = http.Http2ClientConnection.new(
    host_name=where.hostname, port=port, bootstrap=boot, tls_connection_options=tls
).result(30)
seen = {"status": None, "headers": {}}
received = bytearray()


def on_headers(status_code, headers, **_):
    seen["status"] = status_code
    for key, value in headers:
        seen["headers"][key.lower()] = value


stream = link.request(request, on_response=on_headers,
                      on_body=lambda chunk, **_: received.extend(chunk), manual_write=True)
stream.activate()
send_failure = None
for piece, last in ((sealed(event("TextEvent", {"Text": sentence})), False),
                    (sealed(event("CloseStreamEvent", {})), False), (sealed(b""), True)):
    try:
        stream.write_data(io.BytesIO(piece), last).result(30)
    except Exception as exc:  # the server may end the stream before every event is written
        send_failure = type(exc).__name__
        break
stream.completion_future.result(90)
link.close().result(15)

report = {"status": seen["status"], "error_type": seen["headers"].get("x-amzn-errortype"),
          "send_failure": send_failure, "kinds": [], "audio_bytes": 0, "audio_head": "",
          "closed": None, "body": None}
if seen["status"] == 200:
    audio = b""
    for heads, payload in messages(bytes(received)):
        kind = heads.get(":event-type") or heads.get(":exception-type")
        report["kinds"].append(kind)
        if kind == "AudioEvent":
            audio += payload
        elif kind == "StreamClosedEvent":
            report["closed"] = json.loads(payload or b"{}")
        elif heads.get(":message-type") == "exception":
            report["body"] = json.loads(payload or b"{}")
    report["audio_bytes"] = len(audio)
    report["audio_head"] = audio[:3].hex()
else:
    try:
        report["body"] = json.loads(bytes(received) or b"{}")
    except ValueError:
        report["body"] = {"unparsed": bytes(received)[:400].decode("utf-8", "replace")}
print(json.dumps(report))
"""


def _open_stream(ctx, voice: str) -> dict:
    """One synthesis stream of ``_SENTENCE`` in ``voice`` on the generative engine, decoded."""
    # awscrt does not read a custom trust bundle from the environment, so it is handed over.
    bundle = ctx.http_verify if isinstance(ctx.http_verify, str) else ""
    endpoint = ctx.service_url(f"https://polly.{ctx.region}.amazonaws.com")
    proc = subprocess.run(
        [sys.executable, "-I", "-c", _CLIENT, endpoint, ctx.region, voice, _SENTENCE, bundle],
        env=ctx.subprocess_env(),
        capture_output=True,
        text=True,
        timeout=150,
    )
    assert proc.returncode == 0, f"stream client exit {proc.returncode}: {proc.stderr[-900:]!r}"
    return json.loads(proc.stdout.strip().splitlines()[-1])


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A synthesis stream refuses a voice id of the custom vc- form as an invalid VoiceId outside
    the provided voices' enum, with no audio, while a provided generative voice streams mp3.

    Reference: https://docs.aws.amazon.com/polly/latest/APIReference/API_StartSpeechSynthesisStream.html
    """
    polly = ctx.client("polly")
    pages = polly.get_paginator("describe_voices").paginate(
        Engine="generative", LanguageCode="en-US"
    )
    listed = {voice["Id"] for page in pages for voice in page["Voices"]}
    assert "Matthew" in listed, f"generative en-US voices listed: {sorted(listed)!r}"

    control = _open_stream(ctx, "Matthew")
    assert control["status"] == 200, f"the provided voice's stream answered {control!r}"
    assert "AudioEvent" in control["kinds"], f"no audio in the control stream: {control!r}"
    assert control["kinds"][-1] == "StreamClosedEvent", f"control events: {control['kinds']!r}"
    assert control["closed"] == {"RequestCharacters": len(_SENTENCE)}, (
        f"StreamClosedEvent was {control['closed']!r}; {len(_SENTENCE)} characters were sent"
    )
    head = bytes.fromhex(control["audio_head"])
    assert head == b"ID3" or (head[:1] == b"\xff" and head[1] & 0xE0 == 0xE0), (
        f"{control['audio_bytes']} audio bytes that do not start as mp3: {head!r}"
    )

    custom_form = ctx.unique_name("vc-")
    refused = _open_stream(ctx, custom_form)
    code = (refused["error_type"] or "").split(":")[0]
    body = refused["body"] or {}
    got = (refused["status"], code, body.get("message"), body.get("reason"))
    assert got == (
        400,
        "ValidationException",
        "1 validation error detected: Invalid VoiceId parameter",
        "fieldValidationFailed",
    ), f"a stream for the custom voice id form answered {refused!r}"
    fields = body.get("fields") or []
    assert [f.get("name") for f in fields] == ["VoiceId"], f"refused fields: {fields!r}"
    lead = f"Value '{custom_form}' failed to satisfy constraint: Member must satisfy enum value set: ["
    detail = fields[0].get("message", "")
    assert detail.startswith(lead) and detail.endswith("]"), f"field message: {detail!r}"
    allowed = {name.strip() for name in detail[len(lead):-1].split(",")}
    assert listed <= allowed, (
        f"generative voices absent from the enum named in the refusal: {sorted(listed - allowed)!r}"
    )
    assert refused["kinds"] == [] and refused["audio_bytes"] == 0, (
        f"the refused stream still carried events: {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
