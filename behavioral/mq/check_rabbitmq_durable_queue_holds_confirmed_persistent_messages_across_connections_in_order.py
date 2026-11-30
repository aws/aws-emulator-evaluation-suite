"""rabbitmq-durable-queue-holds-confirmed-persistent-messages-across-connections-in-order."""
from __future__ import annotations

import secrets
import socket
import ssl
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rabbitmq-durable-queue-holds-confirmed-persistent-messages-across-connections-in-order"
GROUP = "native-protocol"
SERVICES = ["mq"]

#: Marks a native data-plane failure, so a socket error in the message is not read as the runner's.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"
_COUNT = 5


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """Over AMQP 0-9-1, confirmed persistent messages routed by a durable exchange to a durable
    RabbitMQ queue outlive their producer's connection and arrive in publish order with their
    properties intact; a requeued reject returns redelivered and acks leave the queue empty."""
    endpoint, username, password = _rabbitmq_broker(ctx)
    queue, exchange = ctx.unique_name("sim2real.orders."), ctx.unique_name("sim2real.ex.")
    classic = {"x-queue-type": "classic"}

    producer = _amqp_session(ctx, endpoint, username, password)
    producer.exchange_declare(exchange, "direct")
    declared = producer.queue_declare(queue, arguments=classic)
    assert declared == (0, 0), f"expected a new durable queue to be empty, got {declared!r}"
    producer.queue_bind(queue, exchange, "orders")
    bodies = [f"order-{i}:{secrets.token_hex(8)}".encode() for i in range(_COUNT)]
    sent = [
        {"content_type": "text/plain", "delivery_mode": 2, "message_id": f"m{i}",
         "headers": {"seq": i, "source": "sim2real"}}
        for i in range(_COUNT)
    ]
    for body, props in zip(bodies, sent):
        producer.publish(exchange, "orders", body, props)
    producer.wait_confirms()
    producer.close()

    consumer = _amqp_session(ctx, endpoint, username, password)
    held = consumer.queue_declare(queue, passive=True)
    assert held == (_COUNT, 0), (
        f"expected the durable queue to hold the {_COUNT} confirmed messages and no consumer after "
        f"the producer left, got (message_count, consumer_count) = {held!r}"
    )
    first = consumer.get(queue)
    assert first is not None and first["body"] == bodies[0] and first["redelivered"] is False, (
        f"expected the first published message, not yet redelivered, got {first!r}"
    )
    consumer.reject(first["tag"], requeue=True)
    again = consumer.get(queue)
    assert again is not None and again["body"] == bodies[0] and again["redelivered"] is True, (
        f"expected the requeued message back at the head flagged redelivered, got {again!r}"
    )
    received = [again]
    while (message := consumer.get(queue)) is not None:
        received.append(message)
    got = [m["body"] for m in received]
    assert got == bodies, f"expected the {_COUNT} messages in publish order {bodies!r}, got {got!r}"
    for i, message in enumerate(received):
        assert message["props"] == sent[i], (
            f"expected message {i} to keep its properties {sent[i]!r}, got {message['props']!r}"
        )
        assert (message["exchange"], message["routing_key"]) == (exchange, "orders"), (
            f"expected message {i} routed by {exchange} with key 'orders', got "
            f"{(message['exchange'], message['routing_key'])!r}"
        )
        consumer.ack(message["tag"])
    # Unacked deliveries return to the queue when their connection closes, so only a fresh
    # connection shows whether the acks took effect.
    consumer.close()

    checker = _amqp_session(ctx, endpoint, username, password)
    left = checker.queue_declare(queue, passive=True)
    assert left == (0, 0), f"expected the queue empty once every message was acked, got {left!r}"
    try:
        checker.queue_declare(queue, durable=False, arguments=classic)
    except _AmqpClosed as exc:
        refused = exc.reply
    else:
        refused = None
    want = (406, f"PRECONDITION_FAILED - inequivalent arg 'durable' for queue '{queue}' in vhost '/': "
                 "received 'false' but current is 'true'")
    assert refused == want, (
        f"expected redeclaring the durable queue as transient to close the channel with {want!r}, "
        f"got {refused!r}"
    )
    # The refusal closed the channel; the queue and exchange are deleted over a session of their own.
    cleanup = _amqp_session(ctx, endpoint, username, password)
    cleanup.queue_delete(queue)
    cleanup.exchange_delete(exchange)


# ===== waits and teardown =====

#: Every teardown wait of one run shares one deadline inside the runner's cleanup budget.
_TEARDOWN_S = 840.0

_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": CHECK},
]


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _teardown_clock():
    """One run's teardown deadline, started by the first teardown wait that reads it."""
    started: list[float] = []

    def deadline() -> float:
        if not started:
            started.append(time.monotonic() + _TEARDOWN_S)
        return started[0]

    return deadline


def _code(exc: ClientError) -> str:
    """The error code without its modeled Fault/Exception suffix."""
    code = exc.response.get("Error", {}).get("Code") or ""
    for suffix in ("Fault", "Exception"):
        if code.endswith(suffix) and len(code) > len(suffix):
            return code[: -len(suffix)]
    return code


def _until(ctx, probe, done, *, cap_s, what, failed=lambda _: False):
    """Poll ``probe`` until ``done`` holds; raises naming the last observation, at once when
    ``failed`` holds."""
    timeout_s = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if done(last):
            return last
        if failed(last):
            raise AssertionError(f"{what}: reached a failed state instead: {last!r}")
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"{what}: the run budget ended first; not graded")
            raise AssertionError(f"{what} not reached within {timeout_s:.0f}s; last observed {last!r}")
        time.sleep(2)


def _delete_until_gone(clock, delete, describe, gone_code, busy, what):
    """A cleanup deleting a resource, retried while ``busy(exc)`` holds, then, given a
    ``describe``, waiting until it finds the resource gone."""

    def _cleanup():
        deadline = clock()
        while True:
            try:
                delete()
                break
            except ClientError as exc:
                if _code(exc) == gone_code:
                    return
                if not busy(exc) or time.monotonic() >= deadline:
                    raise
            time.sleep(5)
        while describe is not None and describe() is not None:
            if time.monotonic() >= deadline:
                raise AssertionError(f"{what} still exists at the teardown deadline after its delete")
            time.sleep(5)

    return _cleanup


def _private_group(ctx, clock, port: int, purpose: str) -> str:
    """A security group of this check in the run's network admitting only the in-VPC runner on
    ``port``; its cleanup waits while the deleted datastore's interfaces still hold it."""
    ec2 = ctx.client("ec2")
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description=f"sim2real {purpose} data plane, in-VPC runner only",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]

    def _cleanup():
        deadline = clock()
        while True:
            try:
                ec2.delete_security_group(GroupId=group_id)
                return
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code")
                if code == "InvalidGroup.NotFound":
                    return
                if code != "DependencyViolation" or time.monotonic() >= deadline:
                    raise
            time.sleep(5)

    ctx.on_cleanup(_cleanup)
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[ctx.private_ingress(port)])
    return group_id


# ===== the broker =====

_AMQPS_PORT = 5671
_BROKER_WAIT_S = 1800.0


def _broker_state(mq, broker_id):
    try:
        return mq.describe_broker(BrokerId=broker_id)
    except ClientError as exc:
        if _code(exc) == "NotFound":
            return None
        raise


def _rabbitmq_broker(ctx) -> tuple[str, str, str]:
    """A single-instance RabbitMQ broker in a private subnet, admitting only the in-VPC runner.

    Returns ``(amqps endpoint, username, password)`` once the broker is RUNNING.
    """
    mq = ctx.client("mq")
    clock = _teardown_clock()
    group_id = _private_group(ctx, clock, _AMQPS_PORT, "mq")

    username = ctx.unique_name("sim2real")
    password = "Sim2Real-" + secrets.token_hex(12)
    broker_id = mq.create_broker(
        BrokerName=ctx.unique_name("sim2real-behav-rmq-"),
        DeploymentMode="SINGLE_INSTANCE",
        EngineType="RABBITMQ",
        EngineVersion="3.13",
        AutoMinorVersionUpgrade=True,
        HostInstanceType="mq.m5.large",
        PubliclyAccessible=False,
        SubnetIds=ctx.network().private_subnet_ids[:1],
        SecurityGroups=[group_id],
        Users=[{"Username": username, "Password": password}],
        Tags={t["Key"]: t["Value"] for t in _TAGS},
    )["BrokerId"]
    ctx.on_cleanup(_delete_until_gone(
        clock,
        lambda: mq.delete_broker(BrokerId=broker_id),
        lambda: _broker_state(mq, broker_id),
        "NotFound",
        lambda exc: _code(exc) == "Conflict",
        f"broker {broker_id}",
    ))
    broker = _until(
        ctx,
        lambda: _broker_state(mq, broker_id),
        lambda b: b is not None and b.get("BrokerState") == "RUNNING",
        cap_s=_BROKER_WAIT_S,
        what=f"broker {broker_id} RUNNING",
        failed=lambda b: b is not None and b.get("BrokerState") == "CREATION_FAILED",
    )
    endpoints = [e for i in broker.get("BrokerInstances") or [] for e in i.get("Endpoints") or []]
    amqps = [e for e in endpoints if e.startswith("amqps://")]
    assert amqps, f"a RUNNING RabbitMQ broker advertised no amqps:// endpoint: {endpoints!r}"
    return amqps[0], username, password


# ===== AMQP 0-9-1, framed by hand =====
#
# The protocol over TLS on the standard library: no AMQP client is in the runner's declared
# dependencies. The session returns what the broker sent; every assertion is in run().

_AMQP_CONNECT_S = 10
_AMQP_IO_S = 30
_FRAME_END = b"\xce"
_CH = 1

#: Basic content properties in property-flag order (bit 15 down), with their field types.
_PROPS = (
    ("content_type", "shortstr"), ("content_encoding", "shortstr"), ("headers", "table"),
    ("delivery_mode", "octet"), ("priority", "octet"), ("correlation_id", "shortstr"),
    ("reply_to", "shortstr"), ("expiration", "shortstr"), ("message_id", "shortstr"),
    ("timestamp", "longlong"), ("type", "shortstr"), ("user_id", "shortstr"),
    ("app_id", "shortstr"), ("cluster_id", "shortstr"),
)


def _shortstr(value: str) -> bytes:
    raw = value.encode()
    return struct.pack("B", len(raw)) + raw


def _longstr(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def _field(value) -> bytes:
    if isinstance(value, bool):
        return b"t" + struct.pack("B", value)
    if isinstance(value, int):
        return (b"I" + struct.pack(">i", value)) if -(2**31) <= value < 2**31 else (b"l" + struct.pack(">q", value))
    if isinstance(value, str):
        return b"S" + _longstr(value.encode())
    if isinstance(value, bytes):
        return b"x" + _longstr(value)
    if isinstance(value, dict):
        return b"F" + _table(value)
    if isinstance(value, list):
        body = b"".join(_field(v) for v in value)
        return b"A" + struct.pack(">I", len(body)) + body
    raise TypeError(f"cannot encode {value!r} as an AMQP field")


def _table(values: dict) -> bytes:
    body = b"".join(_shortstr(k) + _field(v) for k, v in values.items())
    return struct.pack(">I", len(body)) + body


class _Reader:
    """Sequential reads of AMQP field types from one frame payload."""

    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, fmt: str):
        value = struct.unpack_from(fmt, self.data, self.pos)
        self.pos += struct.calcsize(fmt)
        return value[0]

    def raw(self, n: int) -> bytes:
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def shortstr(self) -> str:
        return self.raw(self.take("B")).decode()

    def longstr(self) -> bytes:
        return self.raw(self.take(">I"))

    def table(self) -> dict:
        end = self.take(">I") + self.pos
        out = {}
        while self.pos < end:
            key = self.shortstr()
            out[key] = self.field()
        return out

    def field(self):
        kind = self.raw(1)
        simple = {b"b": ">b", b"B": ">B", b"s": ">h", b"u": ">H", b"I": ">i", b"i": ">I",
                  b"l": ">q", b"L": ">Q", b"f": ">f", b"d": ">d", b"T": ">Q"}
        if kind in simple:
            return self.take(simple[kind])
        if kind == b"t":
            return self.take("B") != 0
        if kind == b"S":
            return self.longstr().decode()
        if kind == b"x":
            return self.longstr()
        if kind == b"F":
            return self.table()
        if kind == b"A":
            end = self.take(">I") + self.pos
            items = []
            while self.pos < end:
                items.append(self.field())
            return items
        if kind == b"D":
            scale = self.take("B")
            return self.take(">i") / (10**scale)
        if kind == b"V":
            return None
        raise ValueError(f"unsupported AMQP field type {kind!r}")


def _properties(props: dict) -> bytes:
    flags, out = 0, b""
    for i, (name, kind) in enumerate(_PROPS):
        if name not in props:
            continue
        flags |= 1 << (15 - i)
        value = props[name]
        out += {"shortstr": _shortstr, "table": _table,
                "octet": lambda v: struct.pack("B", v), "longlong": lambda v: struct.pack(">Q", v)}[kind](value)
    return struct.pack(">H", flags) + out


def _read_properties(reader: _Reader) -> dict:
    flags = reader.take(">H")
    out = {}
    for i, (name, kind) in enumerate(_PROPS):
        if flags & (1 << (15 - i)):
            out[name] = {"shortstr": reader.shortstr, "table": reader.table,
                         "octet": lambda: reader.take("B"), "longlong": lambda: reader.take(">Q")}[kind]()
    return out


class _AmqpClosed(Exception):
    """The broker closed the channel or the connection; ``reply`` is its ``(code, text)``."""

    def __init__(self, reply):
        super().__init__(f"the broker closed the session: {reply!r}")
        self.reply = reply


class _Amqp:
    """One AMQP 0-9-1 connection with channel 1 open and publisher confirms on."""

    def __init__(self, host: str, port: int, username: str, password: str):
        raw = socket.create_connection((host, port), timeout=_AMQP_CONNECT_S)
        tls = ssl.create_default_context()
        # The session encrypts without verifying the broker's identity (SimParity CONTRACT.md,
        # Artifact TLS).
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        try:
            self._sock = tls.wrap_socket(raw, server_hostname=host)
        except OSError:
            raw.close()
            raise
        self._sock.settimeout(_AMQP_IO_S)
        self._buf = b""
        self._published = 0
        self._unconfirmed: set[int] = set()
        try:
            self._open(username, password)
        except BaseException:
            self._sock.close()
            raise

    def _open(self, username: str, password: str) -> None:
        self._sock.sendall(b"AMQP\x00\x00\x09\x01")
        _, start = self._expect(0, (10, 10))
        start.take("B"), start.take("B"), start.table()
        mechanisms = start.longstr().decode().split()
        assert "PLAIN" in mechanisms, f"the broker offers no PLAIN mechanism: {mechanisms!r}"
        self._method(0, 10, 11, _table({"product": "sim2real", "capabilities": {"authentication_failure_close": True}}) + _shortstr("PLAIN")
                     + _longstr(f"\x00{username}\x00{password}".encode()) + _shortstr("en_US"))
        _, tune = self._expect(0, (10, 30))
        channel_max, frame_max = tune.take(">H"), tune.take(">I")
        self._frame_max = frame_max or 131072
        self._method(0, 10, 31, struct.pack(">HIH", channel_max, self._frame_max, 0))
        self._method(0, 10, 40, _shortstr("/") + _shortstr("") + b"\x00")
        self._expect(0, (10, 41))
        self._method(_CH, 20, 10, _shortstr(""))
        self._expect(_CH, (20, 11))
        self._method(_CH, 85, 10, b"\x00")
        self._expect(_CH, (85, 11))

    def close(self) -> None:
        try:
            self._method(0, 10, 50, struct.pack(">H", 200) + _shortstr("bye") + struct.pack(">HH", 0, 0))
            self._expect(0, (10, 51))
        except (OSError, _AmqpClosed, ValueError):
            pass
        try:
            self._sock.close()
        except OSError:
            pass

    # ---- framing -------------------------------------------------------------------------

    def _send(self, kind: int, channel: int, payload: bytes) -> None:
        self._sock.sendall(struct.pack(">BHI", kind, channel, len(payload)) + payload + _FRAME_END)

    def _method(self, channel: int, class_id: int, method_id: int, args: bytes) -> None:
        self._send(1, channel, struct.pack(">HH", class_id, method_id) + args)

    def _recv(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise ConnectionError("the broker closed the AMQP connection")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _frame(self) -> tuple[int, int, bytes]:
        kind, channel, size = struct.unpack(">BHI", self._recv(7))
        payload = self._recv(size)
        end = self._recv(1)
        if end != _FRAME_END:
            raise ValueError(f"an AMQP frame ended with {end!r}, not 0xCE")
        return kind, channel, payload

    def _next_method(self) -> tuple[int, tuple[int, int], _Reader]:
        """The next method frame as ``(channel, ids, reader past the ids)``.

        Heartbeats are skipped, a publisher confirm settles its tags before it is returned, a nack
        fails the check and a close from the broker is acknowledged and raised.
        """
        while True:
            kind, ch, payload = self._frame()
            if kind == 8:
                continue
            if kind != 1:
                raise ValueError(f"expected a method frame, got frame type {kind} on channel {ch}")
            reader = _Reader(payload)
            ids = (reader.take(">H"), reader.take(">H"))
            if ids in ((10, 50), (20, 40)):
                reply = (reader.take(">H"), reader.shortstr())
                self._method(ch, ids[0], ids[1] + 1, b"")
                raise _AmqpClosed(reply)
            if ids in ((60, 80), (60, 120)):
                tag, multiple = reader.take(">Q"), reader.take("B") & 1
                settled = {t for t in self._unconfirmed if t <= tag} if multiple else {tag}
                if ids == (60, 120):
                    raise AssertionError(f"the broker nacked publish(es) {sorted(settled)!r}")
                self._unconfirmed -= settled
            return ch, ids, reader

    def _expect(self, channel: int, *methods: tuple[int, int]) -> tuple[tuple[int, int], _Reader]:
        """The next method on ``channel``, which must be one of ``methods``: ``(ids, reader)``."""
        ch, ids, reader = self._next_method()
        while ids == (60, 80):
            ch, ids, reader = self._next_method()
        if ch != channel or ids not in methods:
            raise ValueError(f"expected one of {methods} on channel {channel}, got {ids} on {ch}")
        return ids, reader

    def _content(self) -> tuple[dict, bytes]:
        kind, _, payload = self._frame()
        assert kind == 2, f"expected a content header frame, got frame type {kind}"
        reader = _Reader(payload)
        reader.take(">H"), reader.take(">H")
        size = reader.take(">Q")
        props = _read_properties(reader)
        body = b""
        while len(body) < size:
            kind, _, chunk = self._frame()
            assert kind == 3, f"expected a content body frame, got frame type {kind}"
            body += chunk
        return props, body

    # ---- operations ----------------------------------------------------------------------

    def exchange_declare(self, name: str, kind: str = "direct", *, durable: bool = True) -> None:
        self._method(_CH, 40, 10, struct.pack(">H", 0) + _shortstr(name) + _shortstr(kind)
                     + struct.pack("B", 2 if durable else 0) + _table({}))
        self._expect(_CH, (40, 11))

    def exchange_delete(self, name: str) -> None:
        self._method(_CH, 40, 20, struct.pack(">H", 0) + _shortstr(name) + b"\x00")
        self._expect(_CH, (40, 21))

    def queue_declare(self, name: str, *, durable: bool = True, passive: bool = False,
                      arguments: dict | None = None) -> tuple[int, int]:
        """``(message_count, consumer_count)`` the broker reports for the queue."""
        bits = (1 if passive else 0) | (2 if durable else 0)
        self._method(_CH, 50, 10, struct.pack(">H", 0) + _shortstr(name) + struct.pack("B", bits)
                     + _table(arguments or {}))
        _, reader = self._expect(_CH, (50, 11))
        reader.shortstr()
        return reader.take(">I"), reader.take(">I")

    def queue_bind(self, queue: str, exchange: str, routing_key: str) -> None:
        self._method(_CH, 50, 20, struct.pack(">H", 0) + _shortstr(queue) + _shortstr(exchange)
                     + _shortstr(routing_key) + b"\x00" + _table({}))
        self._expect(_CH, (50, 21))

    def queue_delete(self, name: str) -> None:
        self._method(_CH, 50, 40, struct.pack(">H", 0) + _shortstr(name) + b"\x00")
        self._expect(_CH, (50, 41))

    def publish(self, exchange: str, routing_key: str, body: bytes, props: dict) -> None:
        self._method(_CH, 60, 40, struct.pack(">H", 0) + _shortstr(exchange) + _shortstr(routing_key) + b"\x00")
        self._send(2, _CH, struct.pack(">HHQ", 60, 0, len(body)) + _properties(props))
        step = self._frame_max - 8
        for i in range(0, len(body), step):
            self._send(3, _CH, body[i : i + step])
        self._published += 1
        self._unconfirmed.add(self._published)

    def wait_confirms(self) -> None:
        """Read until the broker has confirmed every publish on this channel."""
        while self._unconfirmed:
            ch, ids, _ = self._next_method()
            if ids != (60, 80):
                raise ValueError(f"expected publisher confirms, got method {ids} on channel {ch}")

    def get(self, queue: str) -> dict | None:
        """One message by basic.get without auto-ack, or None when the queue is empty."""
        self._method(_CH, 60, 70, struct.pack(">H", 0) + _shortstr(queue) + b"\x00")
        ids, reader = self._expect(_CH, (60, 71), (60, 72))
        if ids == (60, 72):
            return None
        tag, redelivered = reader.take(">Q"), reader.take("B") != 0
        exchange, routing_key = reader.shortstr(), reader.shortstr()
        props, body = self._content()
        return {"tag": tag, "redelivered": redelivered, "exchange": exchange, "routing_key": routing_key,
                "props": props, "body": body}

    def ack(self, tag: int) -> None:
        self._method(_CH, 60, 80, struct.pack(">QB", tag, 0))

    def reject(self, tag: int, *, requeue: bool) -> None:
        self._method(_CH, 60, 90, struct.pack(">QB", tag, 1 if requeue else 0))


def _amqp_session(ctx, endpoint: str, username: str, password: str) -> _Amqp:
    """A session to the broker's ``amqps://host:port`` endpoint once it accepts one, or the
    data-plane failure; polled, since a broker reports RUNNING a little before it accepts."""
    assert endpoint.startswith("amqps://"), f"expected an amqps:// broker endpoint, got {endpoint!r}"
    host, _, port = endpoint[len("amqps://"):].partition(":")
    host, port = ctx.endpoint_host(host, int(port or _AMQPS_PORT))
    deadline = time.monotonic() + _budget_s(ctx, 300.0)
    while True:
        try:
            session = _Amqp(host, port, username, password)
            break
        except OSError as exc:
            if time.monotonic() >= deadline:
                if _budget_spent(ctx):
                    raise TimeoutError(f"connecting to {host}:{port}: the run budget ended first; not graded") from exc
                raise AssertionError(
                    f"{DATAPLANE_MARKER}: the advertised endpoint {host}:{port} accepted no AMQP "
                    f"session from inside its VPC ({exc!r}); an endpoint that cannot be connected "
                    f"to is not a data plane"
                ) from exc
            time.sleep(5)
    ctx.on_cleanup(session.close)
    return session


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
