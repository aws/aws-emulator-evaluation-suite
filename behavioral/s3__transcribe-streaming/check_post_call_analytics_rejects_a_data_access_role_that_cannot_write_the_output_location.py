"""post-call-analytics-rejects-a-data-access-role-that-cannot-write-the-output-location."""
from __future__ import annotations

import datetime
import hashlib
import hmac
import io
import json
import re
import struct
import threading
import time
import urllib.parse
import uuid
import zlib

from awscrt import http as crt_http
from awscrt import io as crt_io
from botocore.credentials import Credentials
from botocore.eventstream import EventStreamBuffer
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-call-analytics-rejects-a-data-access-role-that-cannot-write-the-output-location"
GROUP = "data-plane"
SERVICES = ["s3", "transcribe-streaming"]

_DEADLINE_S = 600.0
_HOLD_CAP_S = 240.0
_POLICY = "post-call-output-write"
_PREFIX = "calls/"


def _assume_refusal(role_arn: str) -> str:
    return f"Transcribe is not authorized to perform: sts:AssumeRole on {role_arn}"


def _with_role(config: dict, role_arn: str) -> dict:
    settings = dict(config["PostCallAnalyticsSettings"], DataAccessRoleArn=role_arn)
    return dict(config, PostCallAnalyticsSettings=settings)


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Post-call analytics needs a data access role that can write the S3 output location: a role
    without s3:PutObject ends the session with a BadRequestException and stores nothing, while a
    twin role that may write stores the transcript, and so does the first role once granted.
    """
    s3, iam = ctx.client("s3"), ctx.client("iam")
    bucket = _own_bucket(ctx, s3)
    _, writer_arn = _writer_role(ctx, iam, bucket, grant=True)
    reader, reader_arn = _writer_role(ctx, iam, bucket, grant=False)
    assert writer_arn != reader_arn, "the two roles were answered with one ARN"
    pending: list[str] = []
    refused_ids: list[str] = []
    ctx.on_cleanup(lambda: _await_outputs(ctx, s3, bucket, list(pending)))
    pcm = _conversation(_voice(ctx, "Hello, this is the parcel desk.", "Matthew"),
                        _voice(ctx, "My parcel arrived damaged yesterday.", "Joanna"))
    config = {"ChannelDefinitions": [{"ChannelId": 0, "ParticipantRole": "AGENT"},
                                     {"ChannelId": 1, "ParticipantRole": "CUSTOMER"}],
              "PostCallAnalyticsSettings": {"OutputLocation": f"s3://{bucket}/{_PREFIX}",
                                            "DataAccessRoleArn": writer_arn}}

    control_id, control = _session(ctx, _with_role(config, writer_arn), pcm,
                                   retry_on=_propagating(writer_arn),
                                   pending=pending, refused_ids=refused_ids)
    _assert_streamed(control, "the role that may write")

    refused_id, refused = _session(ctx, _with_role(config, reader_arn), pcm,
                                   retry_on={_assume_refusal(reader_arn)},
                                   pending=pending, refused_ids=refused_ids)
    assert refused["status"] == 200, (
        f"the session answered {refused['status']!r}: {refused['raw'][:400]!r}")
    got = [(kind, name, body.get("Message")) for kind, name, body in refused["events"]]
    assert got == [("exception", "BadRequestException", _NO_WRITE)], (
        f"a role without write access streamed {got!r}")

    _grant_write(ctx, iam, reader, bucket, reader_arn.split(":")[1])
    restored_id, restored = _session(ctx, _with_role(config, reader_arn), pcm,
                                     retry_on=_propagating(reader_arn),
                                     pending=pending, refused_ids=refused_ids)
    _assert_streamed(restored, "the role once granted the write")
    streamed_at = time.monotonic()

    keys = [f"{_PREFIX}analytics/{control_id}.json", f"{_PREFIX}analytics/{restored_id}.json"]
    stored = _await_outputs(ctx, s3, bucket, keys)
    latency = time.monotonic() - streamed_at
    missing = [k for k in keys if k not in stored]
    assert missing == [], (
        f"no post-call transcript at {missing!r}; the bucket holds {sorted(stored)!r}")
    assert refused_id in refused_ids, "the refused session was not recorded as refused"
    # The refused sessions streamed before the restored one, whose transcript took ``latency``
    # to appear; absence is held for twice that again past its arrival.
    _hold_absent(ctx, s3, bucket, refused_ids, min(_HOLD_CAP_S, max(10.0, 2.0 * latency)))
    for session_id, key in zip((control_id, restored_id), keys):
        body = json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
        assert body.get("SessionId") == session_id, (
            f"{key!r} names session {body.get('SessionId')!r}")


def _assert_streamed(answer: dict, who: str) -> None:
    assert answer["status"] == 200, (
        f"the session with {who} answered {answer['status']!r}: {answer['raw'][:400]!r}")
    kinds = sorted({(kind, name) for kind, name, _ in answer["events"]})
    assert kinds == [("event", "UtteranceEvent")], f"the session with {who} streamed {kinds!r}"
    roles = sorted({body.get("ParticipantRole") for _, _, body in answer["events"]
                    if body.get("Transcript")})
    assert roles == ["AGENT", "CUSTOMER"], f"the session with {who} attributed {roles!r}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_bucket(ctx, s3) -> str:
    """A fresh bucket in the run's Region, emptied and deleted in cleanup."""
    bucket = ctx.unique_name("sim2real-xsvc-pca").lower()[:63].rstrip("-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete(s3, b))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": "post-call"}]})
    return bucket


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every object, then the bucket; a late object makes the delete retry, boundedly."""
    for attempt in range(6):
        token = None
        while True:
            page = s3.list_objects_v2(Bucket=bucket, **({"ContinuationToken": token}
                                                       if token else {}))
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
            token = page.get("NextContinuationToken")
            if not token:
                break
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty":
                raise
        time.sleep(2 ** attempt)
    raise AssertionError(f"bucket {bucket!r} still held objects after six emptying rounds")


def _writer_role(ctx, iam, bucket: str, *, grant: bool) -> tuple[str, str]:
    """A role the streaming service may assume; with ``grant`` it may write into ``bucket``."""
    name = ctx.unique_name("sim2real-xsvc-pca")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "transcribe.streaming.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    made = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": "post-call"}])
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    arn = made["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[a-z-]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole answered an ARN of shape {re.sub(r'[0-9]', '9', arn)!r}")
    if grant:
        _grant_write(ctx, iam, name, bucket, arn.split(":")[1])
    return name, arn


def _grant_write(ctx, iam, role: str, bucket: str, partition: str) -> None:
    """Let ``role`` put objects into ``bucket`` of ``partition``; removed in cleanup."""
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:PutObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/*"}]}))
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role_policy(RoleName=r,
                                                                   PolicyName=_POLICY),
                             "NoSuchEntity"))


def _session(ctx, config: dict, pcm: bytes, *, retry_on: set[str], pending: list[str],
             refused_ids: list[str]) -> tuple[str, dict]:
    """Stream one session, again while its only answer is a ``retry_on`` refusal.

    Each session's transcript key joins ``pending`` before it streams, which cleanup waits for,
    and leaves it when the session was refused, whose id joins ``refused_ids`` instead.
    """
    where = urllib.parse.urlsplit(config["PostCallAnalyticsSettings"]["OutputLocation"])
    for attempt in range(6):
        session_id = str(uuid.uuid4())
        key = f"{where.path.lstrip('/')}analytics/{session_id}.json"
        pending.append(key)
        answer = _stream_call(ctx, session_id, config, pcm)
        messages = [body.get("Message") for kind, _, body in answer["events"]
                    if kind == "exception"]
        if messages:
            pending.remove(key)
            refused_ids.append(session_id)
        if len(messages) != 1 or messages[0] not in retry_on:
            return session_id, answer
        # A role or a policy created moments ago takes a few seconds to reach the service.
        time.sleep(2 ** attempt)
    return session_id, answer


def _propagating(role_arn: str) -> set[str]:
    """The refusals a role answers while it, or its write grant, is still propagating."""
    return {f"Transcribe is not authorized to perform: sts:AssumeRole on {role_arn}", _NO_WRITE}


def _voice(ctx, text: str, voice: str) -> bytes:
    """Mono 16-bit little-endian PCM at 16 kHz speaking ``text``."""
    spoken = ctx.client("polly").synthesize_speech(
        Text=text, OutputFormat="pcm", SampleRate=str(_RATE), VoiceId=voice)
    return spoken["AudioStream"].read()


def _conversation(agent: bytes, customer: bytes) -> bytes:
    """Stereo PCM: the agent speaks on the left channel, then the customer on the right."""
    first = agent + bytes(len(customer))
    second = bytes(len(agent)) + customer
    frames = bytearray()
    for at in range(0, len(first), 2):
        frames += first[at:at + 2] + second[at:at + 2]
    return bytes(frames)


def _hold_absent(ctx, s3, bucket: str, ids: list[str], window_s: float) -> None:
    """List ``bucket`` for ``window_s`` and fail on any key naming one of ``ids``."""
    stop = time.monotonic() + window_s
    while True:
        listed = _await_outputs(ctx, s3, bucket, [])
        leaked = sorted(k for k in listed if any(i in k for i in ids))
        assert leaked == [], f"{len(leaked)} object(s) were stored for a refused session"
        if time.monotonic() > stop:
            return
        time.sleep(2.0)


def _await_outputs(ctx, s3, bucket: str, keys: list[str]) -> dict:
    """Poll the bucket until every key in ``keys`` is listed; ``{key: size}`` of those found."""
    left = ctx.time_left()
    budget = _DEADLINE_S if left is None else max(30.0, min(_DEADLINE_S, left - 60.0))
    stop = time.monotonic() + budget
    found: dict = {}
    while True:
        found = {}
        token = None
        while True:
            page = s3.list_objects_v2(Bucket=bucket, **({"ContinuationToken": token}
                                                       if token else {}))
            found.update({o["Key"]: o["Size"] for o in page.get("Contents", [])})
            token = page.get("NextContinuationToken")
            if not token:
                break
        if all(k in found for k in keys) or time.monotonic() > stop:
            return found
        time.sleep(2.0)


# A real-time Call Analytics stream is an HTTP/2 POST whose body is a chain of eventstream
# messages, each signed with the signature of the one before it; the answer is an eventstream.
_RATE = 16000
_FRAME_BYTES = 6400
_PAYLOAD_HASH = "STREAMING-AWS4-HMAC-SHA256-EVENTS"
_NO_WRITE = ("The specified S3 bucket can't be accessed. Make sure you have write permission on "
             "the bucket and try your request again.")


def _es_bytes(name: str, value) -> bytes:
    """One eventstream header as bytes: type 6 for bytes, 8 for an int timestamp, 7 for text."""
    label = name.encode()
    if isinstance(value, bytes):
        kind, body = 6, struct.pack(">H", len(value)) + value
    elif isinstance(value, int):
        kind, body = 8, struct.pack(">q", value)
    else:
        text = value.encode()
        kind, body = 7, struct.pack(">H", len(text)) + text
    return bytes([len(label)]) + label + bytes([kind]) + body


def _es_frame(headers: list, payload: bytes) -> bytes:
    """A whole eventstream message: total and header lengths, prelude CRC, headers, payload, CRC."""
    head = b"".join(_es_bytes(n, v) for n, v in headers)
    prelude = struct.pack(">II", len(head) + len(payload) + 16, len(head))
    message = prelude + struct.pack(">I", zlib.crc32(prelude) & 0xFFFFFFFF) + head + payload
    return message + struct.pack(">I", zlib.crc32(message) & 0xFFFFFFFF)


def _call_events(config: dict, pcm: bytes) -> list[bytes]:
    """The ConfigurationEvent first, then the audio in frames, then the empty AudioEvent."""
    def wrap(kind: str, ctype: str, body: bytes) -> bytes:
        return _es_frame([(":message-type", "event"), (":event-type", kind),
                          (":content-type", ctype)], body)

    out = [wrap("ConfigurationEvent", "application/json", json.dumps(config).encode())]
    for at in range(0, len(pcm), _FRAME_BYTES):
        out.append(wrap("AudioEvent", "application/octet-stream", pcm[at:at + _FRAME_BYTES]))
    out.append(wrap("AudioEvent", "application/octet-stream", b""))
    return out


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def _stream_call(ctx, session_id: str, config: dict, pcm: bytes) -> dict:
    """Run one real-time Call Analytics session; ``{status, headers, raw, events}`` it answered."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    where = urllib.parse.urlsplit(
        ctx.service_url(f"https://transcribestreaming.{ctx.region}.amazonaws.com"))
    tls_on = where.scheme == "https"
    port = where.port or (443 if tls_on else 80)
    path = "/call-analytics-stream-transcription"
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    scope = f"{now[:8]}/{ctx.region}/transcribe/aws4_request"
    headers = {
        "host": where.hostname if where.port is None else f"{where.hostname}:{port}",
        "content-type": "application/vnd.amazon.eventstream",
        "x-amz-content-sha256": _PAYLOAD_HASH, "x-amz-date": now,
        "x-amzn-transcribe-language-code": "en-US",
        "x-amzn-transcribe-media-encoding": "pcm",
        "x-amzn-transcribe-sample-rate": str(_RATE),
        "x-amzn-transcribe-session-id": session_id,
    }
    if creds.token:
        headers["x-amz-security-token"] = creds.token
    names = sorted(headers)
    request_text = "\n".join(["POST", path, "", "".join(f"{n}:{headers[n]}\n" for n in names),
                              ";".join(names), _PAYLOAD_HASH])
    key = ("AWS4" + creds.secret_key).encode()
    for part in (now[:8], ctx.region, "transcribe", "aws4_request"):
        key = _hmac(key, part)
    signature = _hmac(key, "\n".join([
        "AWS4-HMAC-SHA256", now, scope, hashlib.sha256(request_text.encode()).hexdigest()
    ])).hex()
    headers["authorization"] = (f"AWS4-HMAC-SHA256 Credential={creds.access_key}/{scope}, "
                                f"SignedHeaders={';'.join(names)}, Signature={signature}")

    tls = None
    if tls_on:
        options = crt_io.TlsContextOptions()
        if isinstance(ctx.http_verify, str):
            options.override_default_trust_store_from_path(None, ctx.http_verify)
        elif ctx.http_verify is False:
            options.verify_peer = False
        options.alpn_list = ["h2"]
        tls = crt_io.ClientTlsContext(options).new_connection_options()
        tls.set_server_name(where.hostname)
    left = ctx.time_left()
    io_wait = 90.0 if left is None else max(10.0, min(90.0, left - 30.0))
    connection = crt_http.Http2ClientConnection.new(
        where.hostname, port, tls_connection_options=tls).result(io_wait)
    answer = {"status": None, "headers": {}, "raw": b"", "events": []}
    reader = EventStreamBuffer()
    guard = threading.Lock()

    def on_response(http_stream, status_code, headers, **kwargs):
        answer["status"] = status_code
        answer["headers"] = {k.lower(): v for k, v in headers}

    def on_body(http_stream, chunk, **kwargs):
        with guard:
            data = bytes(chunk)
            answer["raw"] += data
            if answer["headers"].get("content-type") != "application/vnd.amazon.eventstream":
                return
            reader.add_data(data)
            for message in reader:
                meta = dict(message.headers)
                answer["events"].append((meta.get(":message-type"),
                                         meta.get(":event-type") or meta.get(":exception-type"),
                                         json.loads(message.payload or b"{}")))

    stream = connection.request(
        crt_http.HttpRequest("POST", path, crt_http.HttpHeaders(list(headers.items()))),
        on_response, on_body, manual_write=True)
    stream.activate()
    try:
        chain = signature
        for payload in [*_call_events(config, pcm), b""]:
            millis = int(time.time() * 1000)
            stamp = datetime.datetime.fromtimestamp(millis / 1000, datetime.timezone.utc)
            chunk_sig = _hmac(key, "\n".join([
                "AWS4-HMAC-SHA256-PAYLOAD", stamp.strftime("%Y%m%dT%H%M%SZ"), scope, chain,
                hashlib.sha256(_es_bytes(":date", millis)).hexdigest(),
                hashlib.sha256(payload).hexdigest()]))
            chain = chunk_sig.hex()
            signed = _es_frame([(":date", millis), (":chunk-signature", chunk_sig)], payload)
            if stream.completion_future.done():
                break  # the service already ended the stream, as it does after an exception
            stream.write_data(io.BytesIO(signed), end_stream=not payload).result(io_wait)
            # fixed-wait: a live caller paces audio; each 100 ms frame is sent every 50 ms.
            time.sleep(0.05)
        stream.completion_future.result(io_wait)
    finally:
        connection.close().result(io_wait)
    return answer


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
