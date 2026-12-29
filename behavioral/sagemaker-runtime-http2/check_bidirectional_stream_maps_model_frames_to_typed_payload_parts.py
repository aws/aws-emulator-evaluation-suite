"""bidirectional-stream-maps-model-frames-to-typed-payload-parts."""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import io
import json
import queue
import struct
import subprocess
import tempfile
import time
import zlib
from pathlib import Path
from urllib.parse import quote, urlsplit

from botocore.eventstream import EventStreamBuffer
from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "bidirectional-stream-maps-model-frames-to-typed-payload-parts"
GROUP = "event-stream"
SERVICES = ["sagemaker-runtime-http2"]

_BASE = (
    "public.ecr.aws/lambda/python:3.12"
    "@sha256:143a29748ffcafd439cae577384eca49776a63a44c49db875c82d8adbd53209d"
)
_VARIANT = "primary"
_INSTANCE_TYPE = "ml.m5.large"
_ENDPOINT_WAIT_S = 900.0
_FRAME_WAIT_S = 30.0

# A WebSocket echo model: each data frame comes back with its own opcode and FIN bit.
_MODEL_SOURCE = r'''
import base64
import hashlib
import socketserver
import struct

_WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class _Conn(socketserver.StreamRequestHandler):
    def _take(self, n):
        data = self.rfile.read(n)
        if len(data) < n:
            raise EOFError
        return data

    def _emit(self, head, payload):
        n = len(payload)
        if n < 126:
            size = bytes([n])
        elif n < 65536:
            size = bytes([126]) + struct.pack(">H", n)
        else:
            size = bytes([127]) + struct.pack(">Q", n)
        self.wfile.write(bytes([head]) + size + payload)
        self.wfile.flush()

    def handle(self):
        start = self.rfile.readline(65537).decode("latin-1")
        if not start.strip():
            return
        target = start.split(" ")[1]
        fields = {}
        while True:
            line = self.rfile.readline(65537).decode("latin-1").strip()
            if not line:
                break
            name, _, value = line.partition(":")
            fields[name.strip().lower()] = value.strip()
        if fields.get("upgrade", "").lower() != "websocket":
            length = int(fields.get("content-length") or 0)
            if length:
                self.rfile.read(length)
            status = "200 OK" if target.split("?")[0] == "/ping" else "404 Not Found"
            self.wfile.write(
                f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode()
            )
            return
        token = fields["sec-websocket-key"].encode() + _WS_GUID
        accept = base64.b64encode(hashlib.sha1(token).digest()).decode()
        self.wfile.write(
            (
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode()
        )
        self.wfile.flush()
        try:
            self._frames()
        except (EOFError, ConnectionError):
            return

    def _frames(self):
        closing = False
        while True:
            b0, b1 = self._take(2)
            opcode = b0 & 0x0F
            size = b1 & 0x7F
            if size == 126:
                size = struct.unpack(">H", self._take(2))[0]
            elif size == 127:
                size = struct.unpack(">Q", self._take(8))[0]
            mask = self._take(4) if b1 & 0x80 else b""
            data = self._take(size)
            if mask:
                data = bytes(c ^ mask[i % 4] for i, c in enumerate(data))
            if opcode == 0x9:
                self._emit(0x8A, data)
            elif opcode == 0x8:
                if not closing:
                    self._emit(0x88, data[:2])
                return
            elif opcode == 0x1 and b0 & 0x80 and data.startswith(b"!close "):
                _, status, reason = data.decode().split(" ", 2)
                self._emit(0x88, struct.pack(">H", int(status)) + reason.encode())
                closing = True
            elif opcode in (0x0, 0x1, 0x2) and not closing:
                self._emit(b0 & 0x8F, data)


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    _Server(("0.0.0.0", 8080), _Conn).serve_forever()
'''

_DOCKERFILE = f"""FROM {_BASE}
LABEL com.amazonaws.sagemaker.capabilities.bidirectional-streaming=true
COPY model.py /opt/program/model.py
ENTRYPOINT ["/var/lang/bin/python3", "-u", "/opt/program/model.py"]
"""


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _docker(env, *args, stdin=None):
    done = subprocess.run(
        ["docker", *args], env=env, input=stdin, capture_output=True, text=True, timeout=900
    )
    assert done.returncode == 0, f"docker {args[0]} exited {done.returncode}: {done.stderr[-600:]}"


def _push_model_image(ctx, ecr, repo_uri: str) -> str:
    """Builds the echo model on the AWS base image and pushes it to the check's repository."""
    image = f"{repo_uri}:echo"
    auth = ecr.get_authorization_token()["authorizationData"][0]
    user, secret = base64.b64decode(auth["authorizationToken"]).decode().split(":", 1)
    registry = urlsplit(auth["proxyEndpoint"]).netloc or auth["proxyEndpoint"]
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        (work / "model.py").write_text(_MODEL_SOURCE)
        (work / "Dockerfile").write_text(_DOCKERFILE)
        env = dict(ctx.subprocess_env(), DOCKER_CONFIG=str(work / "docker-config"))
        info = subprocess.run(["docker", "info"], env=env, capture_output=True, text=True, timeout=60)
        assert info.returncode == 0, f"docker daemon unavailable: {info.stderr[-400:]}"
        _docker(env, "build", "--platform", "linux/amd64", "-t", image, str(work))
        try:
            _docker(env, "login", "--username", user, "--password-stdin", registry, stdin=secret)
            try:
                _docker(env, "push", image)
            finally:
                _docker(env, "logout", registry)
        finally:
            _docker(env, "rmi", "--force", image)
    return image


def _with_role_retry(call):
    """A new execution role is refused until SageMaker can assume it."""
    delay = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _endpoint_gone(sm, name: str) -> None:
    """Deletes the endpoint and waits until it no longer describes, so its role and image stay."""
    absent = "Could not find endpoint"
    try:
        sm.delete_endpoint(EndpointName=name)
    except ClientError as exc:
        if not exc.response["Error"]["Message"].startswith(absent):
            raise
    deadline = time.monotonic() + 240.0
    pause = 2.0
    while True:
        try:
            status = sm.describe_endpoint(EndpointName=name)["EndpointStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Message"].startswith(absent):
                return
            raise
        assert time.monotonic() < deadline, f"endpoint still {status!r} 240s after its delete"
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _drop_lineage(sm, endpoint_arn: str, repo_uri: str) -> None:
    """Deletes the lineage SageMaker records for the deployment, which outlives the endpoint."""

    def gone(call, **kw):
        try:
            call(**kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise

    actions = [
        a["ActionArn"]
        for page in sm.get_paginator("list_actions").paginate(SourceUri=endpoint_arn)
        for a in page["ActionSummaries"]
    ]
    contexts = [
        c["ContextArn"]
        for page in sm.get_paginator("list_contexts").paginate(SourceUri=endpoint_arn)
        for c in page["ContextSummaries"]
    ]
    images = set()
    for arn in actions + contexts:
        for side in ("SourceArn", "DestinationArn"):
            for page in sm.get_paginator("list_associations").paginate(**{side: arn}):
                for link in page["AssociationSummaries"]:
                    source = link["SourceArn"]
                    if source.split(":")[5].startswith("artifact/"):
                        uri = sm.describe_artifact(ArtifactArn=source)["Source"]["SourceUri"]
                        if uri.startswith(repo_uri + ":") or uri.startswith(repo_uri + "@"):
                            images.add(source)
                    gone(sm.delete_association, SourceArn=source, DestinationArn=link["DestinationArn"])
    for arn in actions:
        gone(sm.delete_action, ActionName=arn.split("/", 1)[1])
    for arn in contexts:
        gone(sm.delete_context, ContextName=arn.split("/", 1)[1])
    for arn in sorted(images):
        gone(sm.delete_artifact, ArtifactArn=arn)


def _serve_echo_model(ctx) -> str:
    """An InService endpoint whose one variant runs the echo model; returns its name."""
    ecr, iam, sm = ctx.client("ecr"), ctx.client("iam"), ctx.client("sagemaker")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    repo_name = ctx.unique_name("sim2real-bidi-").lower()
    repo = ecr.create_repository(repositoryName=repo_name, tags=marker)["repository"]
    ctx.on_cleanup(
        _teardown(
            lambda: ecr.delete_repository(repositoryName=repo_name, force=True),
            "RepositoryNotFoundException",
        )
    )

    role_name = ctx.unique_name("sim2real-bidi-exec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "sagemaker.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=marker
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    pull = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": [
                    "ecr:BatchCheckLayerAvailability",
                    "ecr:BatchGetImage",
                    "ecr:GetDownloadUrlForLayer",
                ],
                "Resource": repo["repositoryArn"],
            },
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="pull-model-image", PolicyDocument=json.dumps(pull))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="pull-model-image"),
            "NoSuchEntity",
        )
    )

    image = _push_model_image(ctx, ecr, repo["repositoryUri"])

    model_name = ctx.unique_name("sim2real-bidi-model-")
    _with_role_retry(
        lambda: sm.create_model(
            ModelName=model_name,
            PrimaryContainer={"Image": image},
            ExecutionRoleArn=role_arn,
            Tags=marker,
        )
    )
    ctx.on_cleanup(lambda: sm.delete_model(ModelName=model_name))
    config_name = ctx.unique_name("sim2real-bidi-cfg-")
    sm.create_endpoint_config(
        EndpointConfigName=config_name,
        ProductionVariants=[
            {
                "VariantName": _VARIANT,
                "ModelName": model_name,
                "InitialInstanceCount": 1,
                "InstanceType": _INSTANCE_TYPE,
            }
        ],
        Tags=marker,
    )
    ctx.on_cleanup(lambda: sm.delete_endpoint_config(EndpointConfigName=config_name))
    endpoint = ctx.unique_name("sim2real-bidi-ep-")
    endpoint_arn = sm.create_endpoint(
        EndpointName=endpoint, EndpointConfigName=config_name, Tags=marker
    )["EndpointArn"]

    def retire() -> None:
        _endpoint_gone(sm, endpoint)
        _drop_lineage(sm, endpoint_arn, repo["repositoryUri"])

    ctx.on_cleanup(retire)

    left = ctx.time_left()
    cap = _ENDPOINT_WAIT_S if left is None else max(5.0, min(_ENDPOINT_WAIT_S, left - 120.0))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        desc = sm.describe_endpoint(EndpointName=endpoint)
        if desc["EndpointStatus"] == "InService":
            return endpoint
        assert desc["EndpointStatus"] != "Failed", (
            f"endpoint failed to come up: {desc.get('FailureReason')!r}"
        )
        assert time.monotonic() < deadline, (
            f"endpoint still {desc['EndpointStatus']!r} after {cap:.0f}s"
        )
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _header(name: str, kind: int, value: bytes) -> bytes:
    key = name.encode()
    sized = value if kind == 8 else struct.pack(">H", len(value)) + value
    return bytes([len(key)]) + key + bytes([kind]) + sized


def _message(headers: bytes, payload: bytes) -> bytes:
    prelude = struct.pack(">II", 16 + len(headers) + len(payload), len(headers))
    head = prelude + struct.pack(">I", zlib.crc32(prelude))
    whole = head + headers + payload
    return whole + struct.pack(">I", zlib.crc32(whole))


def _payload_part(data: bytes, data_type: str | None, state: str | None) -> bytes:
    headers = (
        _header(":message-type", 7, b"event")
        + _header(":event-type", 7, b"PayloadPart")
        + _header(":content-type", 7, b"application/octet-stream")
    )
    if data_type is not None:
        headers += _header("DataType", 7, data_type.encode())
    if state is not None:
        headers += _header("CompletionState", 7, state.encode())
    return _message(headers, data)


class _Duplex:
    """One SigV4-signed HTTP/2 InvokeEndpointWithBidirectionalStream exchange."""

    def __init__(self, ctx, endpoint: str):
        from awscrt import http
        from awscrt import io as crt_io

        base = urlsplit(ctx.service_url(f"https://runtime.sagemaker.{ctx.region}.amazonaws.com:8443"))
        env = ctx.subprocess_env()
        self._key_id = env["AWS_ACCESS_KEY_ID"]
        self._secret = env["AWS_SECRET_ACCESS_KEY"]
        self._token = env.get("AWS_SESSION_TOKEN")
        self._region = ctx.region
        self._seed = ""
        self.events: queue.Queue = queue.Queue()
        self.status: int | None = None
        self.response_headers: dict = {}
        self.error_body = b""
        self.fault: Exception | None = None
        self._decoder = EventStreamBuffer()

        tls = None
        if base.scheme == "https":
            options = crt_io.TlsContextOptions()
            if isinstance(ctx.http_verify, str):
                options.override_default_trust_store_from_path(None, ctx.http_verify)
            elif ctx.http_verify is False:
                options.verify_peer = False
            tls = crt_io.ClientTlsContext(options).new_connection_options()
            tls.set_server_name(base.hostname)
            tls.set_alpn_list(["h2"])
        loop = crt_io.EventLoopGroup(1)
        boot = crt_io.ClientBootstrap(loop, crt_io.DefaultHostResolver(loop))
        port = base.port or (443 if base.scheme == "https" else 80)
        self._conn = http.Http2ClientConnection.new(
            host_name=base.hostname, port=port, bootstrap=boot, tls_connection_options=tls
        ).result(30)
        path = f"/endpoints/{endpoint}/invocations-bidirectional-stream"
        request = http.HttpRequest("POST", path, http.HttpHeaders(self._open(base.netloc, path)))
        self._stream = self._conn.request(
            request, on_response=self._on_head, on_body=self._on_body, manual_write=True
        )
        self._stream.activate()

    def _scope_key(self, day: str) -> bytes:
        key = ("AWS4" + self._secret).encode()
        for part in (day, self._region, "sagemaker", "aws4_request"):
            key = hmac.new(key, part.encode(), hashlib.sha256).digest()
        return key

    def _open(self, host: str, path: str) -> list[tuple[str, str]]:
        now = datetime.datetime.now(datetime.timezone.utc)
        stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        signed = {
            "content-type": "application/vnd.amazon.eventstream",
            "host": host,
            "x-amz-content-sha256": "STREAMING-AWS4-HMAC-SHA256-EVENTS",
            "x-amz-date": stamp,
        }
        if self._token:
            signed["x-amz-security-token"] = self._token
        names = sorted(signed)
        canonical = "\n".join(
            ["POST", quote(path, safe="/-_.~"), ""]
            + [f"{n}:{signed[n]}" for n in names]
            + ["", ";".join(names), "STREAMING-AWS4-HMAC-SHA256-EVENTS"]
        )
        scope = f"{day}/{self._region}/sagemaker/aws4_request"
        digest = hashlib.sha256(canonical.encode()).hexdigest()
        text = f"AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{digest}"
        self._seed = hmac.new(self._scope_key(day), text.encode(), hashlib.sha256).hexdigest()
        credential = f"{self._key_id}/{scope}"
        auth = (
            f"AWS4-HMAC-SHA256 Credential={credential}, SignedHeaders={';'.join(names)}, "
            f"Signature={self._seed}"
        )
        return [(n, signed[n]) for n in names] + [("authorization", auth)]

    def _sealed(self, inner: bytes) -> bytes:
        """Wraps one event in the envelope whose signature chains from the previous one."""
        now = datetime.datetime.now(datetime.timezone.utc)
        stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        date = _header(":date", 8, struct.pack(">q", int(now.timestamp()) * 1000))
        scope = f"{day}/{self._region}/sagemaker/aws4_request"
        text = "\n".join(
            [
                "AWS4-HMAC-SHA256-PAYLOAD",
                stamp,
                scope,
                self._seed,
                hashlib.sha256(date).hexdigest(),
                hashlib.sha256(inner).hexdigest(),
            ]
        )
        mac = hmac.new(self._scope_key(day), text.encode(), hashlib.sha256).digest()
        self._seed = mac.hex()
        return _message(date + _header(":chunk-signature", 6, mac), inner)

    def _on_head(self, status_code, headers, **_):
        self.status = status_code
        self.response_headers = {k.lower(): v for k, v in headers}

    def _on_body(self, chunk, **_):
        if self.status != 200:
            self.error_body += chunk
            return
        try:
            self._decoder.add_data(chunk)
            for message in self._decoder:
                self.events.put((dict(message.headers), bytes(message.payload)))
        except Exception as exc:  # reported on the check's thread by next_event
            self.fault = exc

    def send(self, data: bytes, data_type: str | None, state: str | None) -> None:
        frame = self._sealed(_payload_part(data, data_type, state))
        self._stream.write_data(io.BytesIO(frame)).result(15)

    def finish(self) -> int:
        self._stream.write_data(io.BytesIO(self._sealed(b"")), end_stream=True).result(15)
        return self._stream.completion_future.result(60)

    def next_event(self, wait_s: float):
        assert self.fault is None, f"undecodable response event: {self.fault!r}"
        try:
            return self.events.get(timeout=wait_s)
        except queue.Empty:
            return None

    def close(self) -> None:
        self._conn.close().result(15)


def _payload_replies(duplex, count: int) -> list[tuple[bytes, str | None, str | None]]:
    """The next ``count`` response events, each required to be a PayloadPart event."""
    replies = []
    for _ in range(count):
        event = duplex.next_event(_FRAME_WAIT_S)
        assert event is not None, (
            f"only {len(replies)} of {count} PayloadPart replies arrived: {replies!r}; "
            f"status {duplex.status!r}, error body {duplex.error_body[:300]!r}"
        )
        headers, payload = event
        kind = (headers.get(":message-type"), headers.get(":event-type"))
        assert kind == ("event", "PayloadPart"), (
            f"reply {len(replies)} was {kind!r} with payload {payload[:200]!r}, not a PayloadPart event"
        )
        assert headers.get(":content-type") == "application/octet-stream", (
            f"PayloadPart content type {headers.get(':content-type')!r}"
        )
        replies.append((payload, headers.get("DataType"), headers.get("CompletionState")))
    return replies


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "concern:representation", "dp:api", "dp:native", "plane:data")
def run(ctx) -> None:
    """A model's WebSocket frames come back as PayloadPart events: a text frame as DataType UTF8, a
    binary one as BINARY, and a fragmented message as PARTIAL parts closed by a COMPLETE part.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/your-algorithms-inference-code.html
    """
    require_tools("docker")
    endpoint = _serve_echo_model(ctx)
    duplex = _Duplex(ctx, endpoint)
    ctx.on_cleanup(duplex.close)

    # An untyped part travels as a binary frame; one without a state completes its message.
    sent = [
        (b"opening ", "UTF8", "PARTIAL"),
        (b"middle ", "UTF8", "PARTIAL"),
        (b"closing", "UTF8", "COMPLETE"),
        (b"\x00\x7f", None, "PARTIAL"),
        (b"\x80\xff", None, "COMPLETE"),
        (b"untyped whole part", None, None),
    ]
    for data, kind, state in sent:
        duplex.send(data, kind, state)
    replies = _payload_replies(duplex, len(sent))

    assert duplex.status == 200, f"stream opened with HTTP {duplex.status!r}"
    expected = [
        (b"opening ", "UTF8", "PARTIAL"),
        (b"middle ", "UTF8", "PARTIAL"),
        (b"closing", "UTF8", "COMPLETE"),
        (b"\x00\x7f", "BINARY", "PARTIAL"),
        (b"\x80\xff", "BINARY", "COMPLETE"),
        (b"untyped whole part", "BINARY", "COMPLETE"),
    ]
    assert replies == expected, f"PayloadPart replies {replies!r}, expected {expected!r}"
    status = duplex.finish()
    assert status == 200, f"the stream completed with HTTP {status!r} after the input ended"
    assert duplex.events.empty(), f"an event followed the echoed parts: {duplex.events.get()!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
