"""bidirectional-stream-first-event-not-session-start-rejected."""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import tempfile
import zlib
from urllib.parse import quote

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "bidirectional-stream-first-event-not-session-start-rejected"
GROUP = "event-ordering"
SERVICES = ["bedrock-runtime"]

#: A speech-to-speech model served on the bidirectional stream in this Region.
_SONIC = "amazon.nova-2-sonic-v1:0"
_REFUSAL = "The first event must be a SessionStart event."
_NOT_CHAT = (
    "This action doesn't support the model that you provided. Try again with a supported text or "
    "chat model."
)
_PROMPT = "sim-prompt"
_SYSTEM = "sim-system"
_AUDIO = "sim-audio"

#: SigV4 over HTTP/2 with per-event chained signatures; node:http2 and node:crypto only.
_CLIENT_JS = r"""
const http2 = require("node:http2");
const crypto = require("node:crypto");
const fs = require("node:fs");
const conf = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const env = process.env;
const T = new Uint32Array(256);
for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; T[n] = c >>> 0; }
const crc = (b) => { let c = 0xffffffff; for (const x of b) c = T[(c ^ x) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };
const hdr = (name, type, v) => { const n = Buffer.from(name); return Buffer.concat([Buffer.from([n.length]), n, Buffer.from([type]), v]); };
const strH = (name, v) => { const b = Buffer.from(v); return hdr(name, 7, Buffer.concat([u16(b.length), b])); };
const binH = (name, v) => hdr(name, 6, Buffer.concat([u16(v.length), v]));
const timeH = (name, ms) => { const b = Buffer.alloc(8); b.writeBigInt64BE(BigInt(ms)); return hdr(name, 8, b); };
const msg = (h, p) => { const pre = Buffer.concat([u32(16 + h.length + p.length), u32(h.length)]); const m = Buffer.concat([pre, u32(crc(pre)), h, p]); return Buffer.concat([m, u32(crc(m))]); };
const sha = (b) => crypto.createHash("sha256").update(b).digest("hex");
const mac = (k, s) => crypto.createHmac("sha256", k).update(s).digest();
const amz = (d) => d.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
const key = (day) => mac(mac(mac(mac("AWS4" + env.AWS_SECRET_ACCESS_KEY, day), conf.region), "bedrock"), "aws4_request");
const scopeOf = (day) => `${day}/${conf.region}/bedrock/aws4_request`;
const url = new URL(conf.endpoint);
const when = amz(new Date());
const marker = "STREAMING-AWS4-HMAC-SHA256-EVENTS";
const sh = { "content-type": "application/vnd.amazon.eventstream", host: url.host, "x-amz-content-sha256": marker, "x-amz-date": when };
if (env.AWS_SESSION_TOKEN) sh["x-amz-security-token"] = env.AWS_SESSION_TOKEN;
const names = Object.keys(sh).sort();
const creq = ["POST", conf.path.split("/").map(encodeURIComponent).join("/"), "", names.map((k) => `${k}:${sh[k]}`).join("\n") + "\n", names.join(";"), marker].join("\n");
let prev = mac(key(when.slice(0, 8)), ["AWS4-HMAC-SHA256", when, scopeOf(when.slice(0, 8)), sha(creq)].join("\n")).toString("hex");
const authz = `AWS4-HMAC-SHA256 Credential=${env.AWS_ACCESS_KEY_ID}/${scopeOf(when.slice(0, 8))}, SignedHeaders=${names.join(";")}, Signature=${prev}`;
const sign = (inner) => {
  const d = new Date(); const t = amz(d); const dh = timeH(":date", d.getTime());
  const s = mac(key(t.slice(0, 8)), ["AWS4-HMAC-SHA256-PAYLOAD", t, scopeOf(t.slice(0, 8)), prev, sha(dh), sha(inner)].join("\n"));
  prev = s.toString("hex");
  return msg(Buffer.concat([dh, binH(":chunk-signature", s)]), inner);
};
const chunk = (ev) => msg(Buffer.concat([strH(":event-type", "chunk"), strH(":content-type", "application/json"), strH(":message-type", "event")]),
  Buffer.from(JSON.stringify({ bytes: Buffer.from(ev).toString("base64") })));
const result = { status: null, headers: {}, error: null };
const out = [];
let over = false;
const finish = () => { if (over) return; over = true; fs.writeFileSync(conf.out, Buffer.concat(out)); process.stdout.write(JSON.stringify(result) + "\n"); process.exit(0); };
const session = http2.connect(url.origin);
session.on("error", (e) => { result.error = "session: " + e.message; finish(); });
const rh = { ":method": "POST", ":path": conf.path, ":authority": url.host, authorization: authz };
for (const k of names) if (k !== "host") rh[k] = sh[k];
const req = session.request(rh, { endStream: false });
req.on("response", (h) => { result.status = Number(h[":status"]); for (const k of Object.keys(h)) if (!k.startsWith(":")) result.headers[k] = String(h[k]); });
req.on("data", (c) => out.push(c));
req.on("error", (e) => { result.error = "stream: " + e.message; finish(); });
req.on("end", () => { session.close(); finish(); });
for (const ev of conf.events) req.write(sign(chunk(ev)));
setTimeout(() => { if (!over) { req.write(sign(Buffer.alloc(0))); req.end(); } }, conf.closeAfterMs);
setTimeout(() => { result.error = result.error || "no end of stream"; try { session.close(); } catch (e) {} finish(); }, conf.maxMs);
"""


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A speech model refused by Converse is served on the bidirectional stream, which refuses in-stream
    a first event other than sessionStart and accepts a stream that opens with it.

    Reference: https://docs.aws.amazon.com/nova/latest/nova2-userguide/sonic-input-events.html
    """
    require_tools("node")
    rt = ctx.client("bedrock-runtime")
    try:
        answer = rt.converse(
            modelId=_SONIC,
            messages=[{"role": "user", "content": [{"text": "Hello."}]}],
            inferenceConfig={"maxTokens": 4},
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"Converse served the speech model: {answer.get('stopReason')!r}")
    assert got == ("ValidationException", _NOT_CHAT), f"Converse on the speech model answered {got!r}"

    workdir = tempfile.mkdtemp(prefix="sim2real-bidi-")
    ctx.on_cleanup(lambda d=workdir: shutil.rmtree(d))

    prompt_start = {
        "promptStart": {
            "promptName": _PROMPT,
            "textOutputConfiguration": {"mediaType": "text/plain"},
            "audioOutputConfiguration": {
                "mediaType": "audio/lpcm",
                "sampleRateHertz": 24000,
                "sampleSizeBits": 16,
                "channelCount": 1,
                "voiceId": "matthew",
                "encoding": "base64",
                "audioType": "SPEECH",
            },
        }
    }
    meta, frames = _stream(ctx, rt, workdir, "out-of-order", [{"event": prompt_start}], 6000)
    assert meta["error"] is None, f"the out-of-order stream did not end cleanly: {meta!r}"
    assert meta["status"] == 200, f"expected the stream to open with :status 200, got {meta!r}"
    kinds = [(h.get(":message-type"), h.get(":exception-type")) for h, _ in frames]
    assert kinds == [("exception", "validationException")], (
        f"expected exactly one validationException frame, got {kinds!r}"
    )
    refusal = json.loads(frames[0][1])
    assert refusal == {"message": _REFUSAL}, f"unexpected refusal payload {refusal!r}"

    ordered = [
        {
            "sessionStart": {
                "inferenceConfiguration": {"maxTokens": 64, "topP": 0.9, "temperature": 0.5}
            }
        },
        prompt_start,
        {
            "contentStart": {
                "promptName": _PROMPT,
                "contentName": _SYSTEM,
                "type": "TEXT",
                "interactive": False,
                "role": "SYSTEM",
                "textInputConfiguration": {"mediaType": "text/plain"},
            }
        },
        {
            "textInput": {
                "promptName": _PROMPT,
                "contentName": _SYSTEM,
                "content": "You are a terse assistant.",
            }
        },
        {"contentEnd": {"promptName": _PROMPT, "contentName": _SYSTEM}},
        {
            "contentStart": {
                "promptName": _PROMPT,
                "contentName": _AUDIO,
                "type": "AUDIO",
                "interactive": True,
                "role": "USER",
                "audioInputConfiguration": {
                    "mediaType": "audio/lpcm",
                    "sampleRateHertz": 16000,
                    "sampleSizeBits": 16,
                    "channelCount": 1,
                    "audioType": "SPEECH",
                    "encoding": "base64",
                },
            }
        },
        {
            "audioInput": {
                "promptName": _PROMPT,
                "contentName": _AUDIO,
                # A quarter second of 16 kHz 16-bit silence.
                "content": base64.b64encode(bytes(8000)).decode(),
            }
        },
        {"contentEnd": {"promptName": _PROMPT, "contentName": _AUDIO}},
        {"promptEnd": {"promptName": _PROMPT}},
        {"sessionEnd": {}},
    ]
    meta, frames = _stream(ctx, rt, workdir, "ordered", [{"event": e} for e in ordered], 8000)
    assert meta["error"] is None, f"the ordered stream did not end cleanly: {meta!r}"
    assert meta["status"] == 200, f"expected :status 200 for the ordered stream, got {meta!r}"
    exceptions = [p.decode() for h, p in frames if h.get(":message-type") != "event"]
    assert exceptions == [], f"the ordered stream was refused: {exceptions!r}"
    events = [json.loads(base64.b64decode(json.loads(p)["bytes"]))["event"] for _, p in frames]
    usage = [e["usageEvent"] for e in events if "usageEvent" in e]
    assert usage, f"expected a usageEvent for the system prompt, got event kinds {[sorted(e) for e in events]!r}"
    assert {u["promptName"] for u in usage} == {_PROMPT}, f"usage named other prompts: {usage!r}"


def _stream(ctx, rt, workdir: str, label: str, events: list, close_after_ms: int):
    """Send the events on one signed HTTP/2 bidirectional stream; return its meta and frames."""
    script = os.path.join(workdir, "client.js")
    with open(script, "w", encoding="utf-8") as handle:
        handle.write(_CLIENT_JS)
    out = os.path.join(workdir, f"{label}.bin")
    conf = os.path.join(workdir, f"{label}.json")
    with open(conf, "w", encoding="utf-8") as handle:
        json.dump(
            {
                "endpoint": rt.meta.endpoint_url,
                "region": ctx.region,
                "path": f"/model/{quote(_SONIC, safe='')}/invoke-with-bidirectional-stream",
                "events": [json.dumps(e) for e in events],
                "closeAfterMs": close_after_ms,
                "maxMs": close_after_ms + 20000,
                "out": out,
            },
            handle,
        )
    done = subprocess.run(
        ["node", script, conf],
        env=ctx.subprocess_env(),
        capture_output=True,
        timeout=close_after_ms / 1000 + 40,
        check=False,
    )
    assert done.returncode == 0, f"node client exited {done.returncode}: {done.stderr[-400:]!r}"
    meta = json.loads(done.stdout.decode().strip().splitlines()[-1])
    with open(out, "rb") as handle:
        return meta, _frames(handle.read())


def _frames(raw: bytes) -> list[tuple[dict, bytes]]:
    """Split an event stream into (string headers, payload), checking both CRC-32 fields."""
    frames = []
    at = 0
    while at < len(raw):
        total = int.from_bytes(raw[at : at + 4], "big")
        hlen = int.from_bytes(raw[at + 4 : at + 8], "big")
        body = raw[at : at + total]
        assert len(body) == total and total >= 16, f"truncated frame at byte {at} of {len(raw)}"
        assert zlib.crc32(body[:8]) == int.from_bytes(body[8:12], "big"), f"prelude CRC at {at}"
        assert zlib.crc32(body[:-4]) == int.from_bytes(body[-4:], "big"), f"message CRC at {at}"
        headers = {}
        i, block = 0, body[12 : 12 + hlen]
        while i < len(block):
            name = block[i + 1 : i + 1 + block[i]].decode()
            i += 1 + block[i]
            assert block[i] == 7, f"header {name!r} has value type {block[i]}, expected a string"
            size = int.from_bytes(block[i + 1 : i + 3], "big")
            headers[name] = block[i + 3 : i + 3 + size].decode()
            i += 3 + size
        frames.append((headers, body[12 + hlen : -4]))
        at += total
    return frames


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
