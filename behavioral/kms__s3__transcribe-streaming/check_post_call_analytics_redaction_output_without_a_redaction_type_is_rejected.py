"""post-call-analytics-redaction-output-without-a-redaction-type-is-rejected."""
from __future__ import annotations

import array
import datetime
import hashlib
import hmac
import io
import json
import struct
import threading
import time
import urllib.parse
import uuid
import zlib

from awscrt import http as crt_http
from awscrt import io as crt_io
from botocore.eventstream import EventStreamBuffer
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-call-analytics-redaction-output-without-a-redaction-type-is-rejected"
GROUP = "cross-service"
SERVICES = ["kms", "s3", "transcribe-streaming"]

_RATE = 8000
_AGENT_LINE = "Thank you for calling the garden center. How can I help you today?"
_CUSTOMER_LINE = "I would like to order three bags of tulip bulbs for my backyard."


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion; an already pending key counts only once a read shows it."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _keys_under(s3, bucket: str, prefix: str) -> list[str]:
    found: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        found.extend(o["Key"] for o in page.get("Contents", []))
    return found


def _settle(ctx, s3, bucket: str, awaited: list[str]) -> None:
    """Give the service a bounded time to finish writing ``awaited`` before its access goes away."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(240.0, left - 60.0))
    pause = 2.0
    while time.monotonic() < deadline and not set(awaited) <= set(_keys_under(s3, bucket, "")):
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _empty_bucket(s3, bucket: str) -> None:
    for key in _keys_under(s3, bucket, ""):
        s3.delete_object(Bucket=bucket, Key=key)
    s3.delete_bucket(Bucket=bucket)


def _wait_for(ctx, s3, bucket: str, wanted: list[str]) -> list[str]:
    """Poll the bucket until every key in ``wanted`` is listed; raise naming what is missing."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, left - 90.0)
    pause = 2.0
    while True:
        listed = _keys_under(s3, bucket, "")
        if set(wanted) <= set(listed):
            return listed
        if time.monotonic() > deadline:
            raise AssertionError(f"post-call output {sorted(set(wanted) - set(listed))!r} never "
                                 f"arrived; the bucket lists {listed!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _speech(ctx, text: str, voice: str) -> array.array:
    """Mono 16-bit little-endian samples of ``text`` at 8 kHz."""
    audio = ctx.client("polly").synthesize_speech(
        Text=text, OutputFormat="pcm", SampleRate=str(_RATE), VoiceId=voice)["AudioStream"].read()
    samples = array.array("h")
    samples.frombytes(audio[: len(audio) // 2 * 2])
    return samples


def _two_party_call(agent: array.array, customer: array.array) -> bytes:
    """Interleaved stereo PCM: the agent on channel 0, then the customer on channel 1."""
    gap = _RATE // 2
    total = len(agent) + gap + len(customer) + _RATE
    left = array.array("h", bytes(2 * total))
    right = array.array("h", bytes(2 * total))
    left[0:len(agent)] = agent
    start = len(agent) + gap
    right[start:start + len(customer)] = customer
    both = array.array("h", bytes(4 * total))
    both[0::2] = left
    both[1::2] = right
    return both.tobytes()


class _EventStreamCall:
    """One signed HTTP/2 POST whose body is a chain of signed vnd.amazon.eventstream frames."""

    _SHA = "STREAMING-AWS4-HMAC-SHA256-EVENTS"

    def __init__(self, ctx, path: str, params: dict) -> None:
        env = ctx.subprocess_env()
        self._ctx = ctx
        self._path = path
        self._access = env["AWS_ACCESS_KEY_ID"]
        self._secret = env["AWS_SECRET_ACCESS_KEY"]
        self._token = env.get("AWS_SESSION_TOKEN")
        self._params = params
        self.status = None
        self.headers: dict = {}
        self.raw = b""
        self.events: list[dict] = []
        self._buffer = EventStreamBuffer()
        self._lock = threading.Lock()

    @staticmethod
    def _header(name: str, kind: int, value: bytes) -> bytes:
        label = name.encode()
        body = struct.pack("!B", len(label)) + label + struct.pack("!B", kind)
        if kind == 8:
            return body + value
        return body + struct.pack("!H", len(value)) + value

    @staticmethod
    def _message(headers: bytes, payload: bytes) -> bytes:
        prelude = struct.pack("!II", 16 + len(headers) + len(payload), len(headers))
        framed = prelude + struct.pack("!I", zlib.crc32(prelude)) + headers + payload
        return framed + struct.pack("!I", zlib.crc32(framed))

    def _derive(self, day: str) -> bytes:
        out = ("AWS4" + self._secret).encode()
        for part in (day, self._ctx.region, "transcribe", "aws4_request"):
            out = hmac.new(out, part.encode(), hashlib.sha256).digest()
        return out

    def event(self, event_type: str, content_type: str, payload: bytes) -> bytes:
        block = b"".join([
            self._header(":message-type", 7, b"event"),
            self._header(":event-type", 7, event_type.encode()),
            self._header(":content-type", 7, content_type.encode()),
        ])
        return self._message(block, payload)

    def _on_response(self, http_stream, status_code, headers, **kwargs):
        self.status = status_code
        self.headers = {k.lower(): v for k, v in headers}

    def _on_body(self, http_stream, chunk, **kwargs):
        with self._lock:
            data = bytes(chunk)
            self.raw += data
            if self.headers.get("content-type") != "application/vnd.amazon.eventstream":
                return
            self._buffer.add_data(data)
            for msg in self._buffer:
                meta = dict(msg.headers)
                self.events.append({
                    "message_type": meta.get(":message-type"),
                    "name": meta.get(":event-type") or meta.get(":exception-type"),
                    "payload": json.loads(msg.payload or b"{}"),
                })

    def run(self, frames: list[bytes], pace_s: float) -> None:
        site = urllib.parse.urlsplit(self._ctx.service_url(
            f"https://transcribestreaming.{self._ctx.region}.amazonaws.com"))
        secure = site.scheme == "https"
        port = site.port or (443 if secure else 80)
        now = datetime.datetime.now(datetime.timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        scope = f"{amz_date[:8]}/{self._ctx.region}/transcribe/aws4_request"
        request_headers = {
            "host": site.hostname if site.port is None else f"{site.hostname}:{port}",
            "content-type": "application/vnd.amazon.eventstream",
            "x-amz-content-sha256": self._SHA,
            "x-amz-date": amz_date,
            **self._params,
        }
        if self._token:
            request_headers["x-amz-security-token"] = self._token
        signed_names = sorted(request_headers)
        canonical = "\n".join([
            "POST", self._path, "",
            "".join(f"{n}:{request_headers[n]}\n" for n in signed_names),
            ";".join(signed_names), self._SHA,
        ])
        key = self._derive(amz_date[:8])
        to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope,
                             hashlib.sha256(canonical.encode()).hexdigest()])
        previous = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
        request_headers["authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={self._access}/{scope}, "
            f"SignedHeaders={';'.join(signed_names)}, Signature={previous}")

        tls = None
        if secure:
            options = crt_io.TlsContextOptions()
            if isinstance(self._ctx.http_verify, str):
                options.override_default_trust_store_from_path(None, self._ctx.http_verify)
            elif self._ctx.http_verify is False:
                options.verify_peer = False
            options.alpn_list = ["h2"]
            tls = crt_io.ClientTlsContext(options).new_connection_options()
            tls.set_server_name(site.hostname)
        left = self._ctx.time_left()
        left = 300.0 if left is None else left
        cap = max(10.0, min(120.0, left - 60.0))
        conn = crt_http.Http2ClientConnection.new(
            site.hostname, port, tls_connection_options=tls).result(cap)
        try:
            request = crt_http.HttpRequest(
                "POST", self._path, crt_http.HttpHeaders(list(request_headers.items())))
            stream = conn.request(request, self._on_response, self._on_body, manual_write=True)
            stream.activate()
            # Every frame is signed over the one before it; an empty signed frame ends the input.
            for index, payload in enumerate([*frames, b""]):
                millis = int(time.time() * 1000)
                stamp = datetime.datetime.fromtimestamp(millis / 1000, datetime.timezone.utc)
                date_header = self._header(":date", 8, struct.pack("!q", millis))
                frame_sts = "\n".join([
                    "AWS4-HMAC-SHA256-PAYLOAD", stamp.strftime("%Y%m%dT%H%M%SZ"), scope,
                    previous, hashlib.sha256(date_header).hexdigest(),
                    hashlib.sha256(payload).hexdigest()])
                digest = hmac.new(key, frame_sts.encode(), hashlib.sha256).digest()
                previous = digest.hex()
                outer = self._message(
                    date_header + self._header(":chunk-signature", 6, digest), payload)
                last = index == len(frames)
                stream.write_data(io.BytesIO(outer), end_stream=last).result(cap)
                if self.status is not None and self.status != 200:
                    break
                if not last:
                    time.sleep(pace_s)
            stream.completion_future.result(cap)
        finally:
            conn.close()


_REFUSAL = (
    "You can't include ContentRedactionOutput if redaction isn't enabled. Add "
    "ContentRedactionType to your request and retry"
)


_NOT_WRITABLE = (
    "You either don't have write permission on the specified S3 bucket, or you don't have "
    "permission to use the specified KMS key. Make sure that you have write permission for the "
    "bucket and permission to use the KMS key, then try your request again."
)


def _analyze(ctx, session: str, config: dict, audio: bytes, extra: dict) -> _EventStreamCall:
    """Stream ``audio`` as one Call Analytics session configured by ``config``."""
    call = _EventStreamCall(ctx, "/call-analytics-stream-transcription", {
        "x-amzn-transcribe-language-code": "en-US",
        "x-amzn-transcribe-media-encoding": "pcm",
        "x-amzn-transcribe-sample-rate": str(_RATE),
        "x-amzn-transcribe-session-id": session,
        **extra,
    })
    step = _RATE * 4 // 10  # 100 ms of 16-bit stereo
    frames = [call.event("ConfigurationEvent", "application/json", json.dumps(config).encode())]
    frames += [call.event("AudioEvent", "application/octet-stream", audio[i:i + step])
               for i in range(0, len(audio), step)]
    call.run(frames, 0.025)
    return call


def _refusal(call: _EventStreamCall) -> tuple:
    """(status, exception name, message, transcript events) of a stream expected to be refused."""
    faults = [e for e in call.events if e["message_type"] == "exception"]
    if not faults:
        raise AssertionError(
            f"the stream was accepted: status {call.status!r}, {len(call.events)} events")
    utterances = [e for e in call.events if e["name"] == "UtteranceEvent"]
    return (call.status, faults[0]["name"], faults[0]["payload"].get("Message"), len(utterances))


def _until_writable(ctx, config: dict, audio: bytes, extra: dict, outputs, awaited: list) -> tuple:
    """Start sessions until one is not refused for write access, which a role IAM has not yet
    propagated to the service draws; a bounded number of attempts."""
    delay = 2.0
    for _ in range(6):
        session = str(uuid.uuid4())
        call = _analyze(ctx, session, config, audio, extra)
        faults = [(e["name"], e["payload"].get("Message")) for e in call.events
                  if e["message_type"] == "exception"]
        if faults != [("BadRequestException", _NOT_WRITABLE)]:
            if not faults:
                awaited.extend(outputs(session))
            return session, call
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("every start was refused for write access to the bucket and key")


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A post-call analytics stream naming ContentRedactionOutput without a ContentRedactionType
    is refused with BadRequestException before any transcript and writes nothing; adding the PII
    redaction type makes the same request write its redacted output.

    Reference: https://docs.aws.amazon.com/transcribe/latest/APIReference/API_streaming_PostCallAnalyticsSettings.html
    """
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    key_arn = kms.create_key(
        Description="sim2real post-call analytics output key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _retire_key(kms, k))

    prefix = "calls/"
    refused_session = str(uuid.uuid4())
    bucket = ctx.unique_name("sim2real-xsvc-pca-").lower()
    awaited: list[str] = []
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-xsvc-pca-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "transcribe.streaming.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    key_use = {"Effect": "Allow",
               "Action": ["kms:DescribeKey", "kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey*"],
               "Resource": key_arn}
    bucket_write = {"Effect": "Allow", "Action": "s3:PutObject",
                    "Resource": f"arn:aws:s3:::{bucket}/*"}
    iam.put_role_policy(RoleName=role, PolicyName="output", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [key_use, bucket_write]}))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="output"), "NoSuchEntity"))
    # Runs before the policy and role go: a post-call write still in flight keeps its access.
    ctx.on_cleanup(lambda b=bucket: _settle(ctx, s3, b, awaited))

    audio = _two_party_call(_speech(ctx, _AGENT_LINE, "Matthew"),
                            _speech(ctx, _CUSTOMER_LINE, "Joanna"))
    config = {
        "ChannelDefinitions": [{"ChannelId": 0, "ParticipantRole": "AGENT"},
                               {"ChannelId": 1, "ParticipantRole": "CUSTOMER"}],
        "PostCallAnalyticsSettings": {
            "OutputLocation": f"s3://{bucket}/{prefix}",
            "DataAccessRoleArn": role_arn,
            "OutputEncryptionKMSKeyId": key_arn,
            "ContentRedactionOutput": "redacted",
        },
    }
    # fixed-wait: the service assumes the new role on its own side, so no call here can observe
    # the role becoming assumable.
    time.sleep(10)

    refused = _refusal(_analyze(ctx, refused_session, config, audio, {}))
    assert refused == (200, "BadRequestException", _REFUSAL, 0), (
        f"redaction output without a redaction type answered {refused!r}")

    session, accepted = _until_writable(
        ctx, config, audio, {"x-amzn-transcribe-content-redaction-type": "PII"},
        lambda sid: [f"{prefix}redacted-analytics/{sid}.{ext}" for ext in ("json", "wav")],
        awaited)
    outputs = [f"{prefix}redacted-analytics/{session}.json",
               f"{prefix}redacted-analytics/{session}.wav"]
    faults = [e for e in accepted.events if e["message_type"] == "exception"]
    assert (accepted.status, faults) == (200, []), (
        f"with the PII redaction type the stream answered {accepted.status!r} {faults!r}")

    listed = _wait_for(ctx, s3, bucket, outputs)
    ours = sorted(k for k in listed if session in k)
    assert ours == sorted(outputs), f"the redacted-only session wrote {ours!r}"
    doc = json.loads(s3.get_object(Bucket=bucket, Key=outputs[0])["Body"].read())
    assert doc["ContentMetadata"] == {"Output": "Redacted", "RedactionTypes": ["PII"]}, (
        f"the accepted session's transcript metadata was {doc['ContentMetadata']!r}")
    # A further session started only after that output landed is the barrier: the refused
    # session ended before both accepted ones began, so any write of its own would land first.
    barrier, later = _until_writable(
        ctx, config, audio, {"x-amzn-transcribe-content-redaction-type": "PII"},
        lambda sid: [f"{prefix}redacted-analytics/{sid}.{ext}" for ext in ("json", "wav")],
        awaited)
    later_faults = [e for e in later.events if e["message_type"] == "exception"]
    assert (later.status, later_faults) == (200, []), (
        f"the barrier stream answered {later.status!r} {later_faults!r}")
    listed = _wait_for(ctx, s3, bucket, [f"{prefix}redacted-analytics/{barrier}.json",
                                         f"{prefix}redacted-analytics/{barrier}.wav"])
    leaked = [k for k in listed if refused_session in k]
    assert leaked == [], f"the refused session still wrote {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
