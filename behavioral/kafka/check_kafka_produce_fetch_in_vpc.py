"""kafka-produce-fetch-in-vpc."""
from __future__ import annotations

import base64
import io
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kafka-produce-fetch-in-vpc"
GROUP = 'data-plane'
SERVICES = ['kafka']

# PLAINTEXT, not TLS: the subject is the wire protocol and record format, not transit encryption.
_KAFKA_PORT = 9092
_BROKER_TYPE = "kafka.t3.small"
_KAFKA_VERSION = "3.9.x"
# MSK rejects a NumberOfBrokerNodes that is not a multiple of the client-subnet count, and two is
# the floor for a meaningful replication factor.
_BROKERS = 2


_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


# Marks a data-plane FAIL, so a failure message quoting `Connection refused` or `Read timed out`
# is graded as a fidelity failure rather than an environment error.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


# The Kafka codec lives in _HANDLER_SRC; the check compiles it in this process (see _local_client).

_HANDLER_SRC = r'''"""The Kafka wire codec and the produce/fetch ops, run in this process on the in-VPC runner.

They open sockets, return raw response bytes and make no assertions: every assertion is in the
check, which parses the bytes itself.
"""

from __future__ import annotations

import base64
import io
import socket
import struct
import time

_CONNECT_TIMEOUT_S = 5
_IO_TIMEOUT_S = 5
_DNS_TIMEOUT_S = 3


# ---------------------------------------------------------------- Kafka wire protocol, by hand

_CRC32C_POLY = 0x82F63B78  # Castagnoli, reflected


def _crc32c_table():
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ (_CRC32C_POLY if crc & 1 else 0)
        table.append(crc)
    return table


_CRC32C_TABLE = _crc32c_table()


def _crc32c(data: bytes) -> int:
    """CRC-32C (Castagnoli), which RecordBatch v2 requires.

    NOT `zlib.crc32` — that is the ordinary CRC-32 polynomial, and a batch checksummed with it is
    rejected by a broker as a corrupt message. The two disagree on every non-empty input.
    """
    crc = 0xFFFFFFFF
    for b in data:
        crc = _CRC32C_TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def _varint(value: int) -> bytes:
    """Zigzag-encoded signed varint, the record format's length and delta encoding."""
    u = ((value << 1) ^ (value >> 63)) if value < 0 else (value << 1)
    u &= 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        b = u & 0x7F
        u >>= 7
        if u:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _read_varint(buf) -> int:
    """Decode one zigzag varint, raising ValueError rather than IndexError on bad input.

    Both arms matter because this parses BROKER-supplied bytes: a record truncated mid-varint makes
    `read(1)` return b'' and `[0]` raise IndexError, and a varint whose continuation bit is always
    set would loop with an unbounded shift. Neither is a Python bug at that point — it is the target
    returning something malformed — so it has to surface as a value error the caller can grade,
    never as an opaque crash that gets classified as an unusable instrument.
    """
    shift = result = 0
    while shift < 64:
        chunk = buf.read(1)
        if not chunk:
            raise ValueError("varint truncated: buffer exhausted mid-value")
        b = chunk[0]
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            break
        shift += 7
    else:
        raise ValueError("varint exceeds 64 bits: continuation bit never cleared")
    return (result >> 1) ^ -(result & 1)


def _s16(v):
    return struct.pack(">h", v)


def _s32(v):
    return struct.pack(">i", v)


def _s64(v):
    return struct.pack(">q", v)


def _kstr(s):
    return _s16(len(s.encode())) + s.encode()


def _knullstr(s):
    return _s16(-1) if s is None else _kstr(s)


def _kbytes(b):
    return _s32(-1) if b is None else _s32(len(b)) + b


def _karray(items):
    return _s32(len(items)) + b"".join(items)


def _record(key, value, *, offset_delta: int, ts_delta: int = 0) -> bytes:
    """One v2 record. A NULL key/value is length -1; an EMPTY one is length 0 — the distinction
    this check exists to grade, so it is carried on the wire and never normalised here."""
    body = (
        b"\x00"
        + _varint(ts_delta)
        + _varint(offset_delta)
        + (_varint(-1) if key is None else _varint(len(key)) + key)
        + (_varint(-1) if value is None else _varint(len(value)) + value)
        + _varint(0)  # header count
    )
    return _varint(len(body)) + body


def _record_batch(records, *, base_offset: int = 0, first_ts: int = 0) -> bytes:
    """A v2 RecordBatch. The CRC covers everything AFTER the crc field itself, which is the detail
    that otherwise produces a broker-side 'corrupt message' with no hint as to why."""
    after_crc = (
        _s16(0)                     # attributes
        + _s32(len(records) - 1)    # lastOffsetDelta
        + _s64(first_ts)            # firstTimestamp
        + _s64(first_ts)            # maxTimestamp
        + _s64(-1)                  # producerId
        + _s16(-1)                  # producerEpoch
        + _s32(-1)                  # baseSequence
        + _s32(len(records))
        + b"".join(records)
    )
    body = _s32(-1) + b"\x02" + struct.pack(">I", _crc32c(after_crc)) + after_crc
    return _s64(base_offset) + _s32(len(body)) + body


def _request(api_key: int, api_version: int, correlation_id: int, body: bytes,
             client_id: str = "sim2real") -> bytes:
    frame = _s16(api_key) + _s16(api_version) + _s32(correlation_id) + _knullstr(client_id) + body
    return _s32(len(frame)) + frame


class _Kafka:
    """One broker connection: send a framed request, return the RAW response body bytes.

    Bounded by an aggregate deadline, not only a per-recv timeout: a broker that trickles bytes
    would otherwise reset the per-recv clock on every chunk and outlive the op's budget.
    """

    def __init__(self, host, port, budget_s=_IO_TIMEOUT_S * 6):
        self.deadline = time.monotonic() + budget_s
        self.sock = socket.create_connection((host, int(port)), timeout=_CONNECT_TIMEOUT_S)
        self.sock.settimeout(_IO_TIMEOUT_S)

    def _remaining(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise socket.timeout("aggregate read budget exhausted")
        return left

    def _read_exactly(self, n):
        out = b""
        while len(out) < n:
            self.sock.settimeout(min(_IO_TIMEOUT_S, self._remaining()))
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise ConnectionError(f"broker closed after {len(out)} of {n} bytes")
            out += chunk
        return out

    def call(self, api_key, api_version, correlation_id, body):
        self.sock.settimeout(min(_IO_TIMEOUT_S, self._remaining()))
        self.sock.sendall(_request(api_key, api_version, correlation_id, body))
        size = struct.unpack(">i", self._read_exactly(4))[0]
        if not 0 < size <= 100 * 1024 * 1024:
            raise ValueError(f"implausible response frame size {size}")
        payload = self._read_exactly(size)
        got = struct.unpack(">i", payload[:4])[0]
        if got != correlation_id:
            raise ValueError(f"correlation id mismatch: sent {correlation_id}, got {got}")
        return payload[4:]  # body, correlation id stripped

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def _parse_metadata_v1(body: bytes):
    """Brokers, the CONTROLLER, and each partition's leader — all three route a later request.

    Parsed here only to pick the right connection, never to grade anything. Two different
    requests have to be aimed on MSK 3.6:

      CreateTopics -> the controller. A broker that is not the controller answers
                      NOT_CONTROLLER (41) and does NOT forward, so a topic created against a
                      bootstrap connection simply does not appear.
      Produce/Fetch -> the partition leader. A follower answers NOT_LEADER_OR_FOLLOWER.

    Both would otherwise read as a data-plane defect when they are only a misdirected request.
    """
    buf = io.BytesIO(body)
    rd = lambda n: buf.read(n)  # noqa: E731
    nbrokers = struct.unpack(">i", rd(4))[0]
    brokers = {}
    for _ in range(nbrokers):
        node_id = struct.unpack(">i", rd(4))[0]
        hlen = struct.unpack(">h", rd(2))[0]
        host = rd(hlen).decode()
        port = struct.unpack(">i", rd(4))[0]
        rlen = struct.unpack(">h", rd(2))[0]
        if rlen >= 0:
            rd(rlen)
        brokers[node_id] = {"host": host, "port": port}
    controller_id = struct.unpack(">i", rd(4))[0]
    ntopics = struct.unpack(">i", rd(4))[0]
    topics = []
    for _ in range(ntopics):
        terr = struct.unpack(">h", rd(2))[0]
        tlen = struct.unpack(">h", rd(2))[0]
        name = rd(tlen).decode()
        rd(1)  # is_internal
        nparts = struct.unpack(">i", rd(4))[0]
        parts = []
        for _ in range(nparts):
            perr = struct.unpack(">h", rd(2))[0]
            pid = struct.unpack(">i", rd(4))[0]
            leader = struct.unpack(">i", rd(4))[0]
            for _field in range(2):  # replicas, isr
                cnt = struct.unpack(">i", rd(4))[0]
                rd(4 * cnt)
            parts.append({"error": perr, "partition": pid, "leader": leader})
        topics.append({"error": terr, "name": name, "partitions": parts})
    return {"brokers": brokers, "controller": controller_id, "topics": topics}


def _api_versions_body():
    return b""


def _create_topics_body(topic, partitions, replication, timeout_ms=30000):
    one = _kstr(topic) + _s32(partitions) + _s16(replication) + _karray([]) + _karray([])
    return _karray([one]) + _s32(timeout_ms)


def _metadata_body(topic):
    return _karray([_kstr(topic)])


def _produce_body(topic, partition, batch, *, acks=-1, timeout_ms=15000):
    """acks=-1 (ALL in-sync replicas), and that is not a durability preference — it is what makes
    the records READABLE.

    With acks=1 the leader appends to its own log and acks at once, but the HIGH WATERMARK does not
    advance until the follower has replicated, and a consumer may only read up to the high
    watermark. So an acks=1 produce followed by a fetch legitimately returns base_offset=0,
    error_code=0, high_watermark=0 and ZERO records — every field consistent, nothing readable.
    Measured on MSK with replication factor 2. A client library would paper over this by polling;
    hand-framed, the write has to wait for the replication that makes it visible.
    """
    part = _s32(partition) + _kbytes(batch)
    return _knullstr(None) + _s16(acks) + _s32(timeout_ms) + _karray([_kstr(topic) + _karray([part])])


def _fetch_body(topic, partition, offset, *, max_wait_ms=5000, min_bytes=0, max_bytes=1 << 20):
    part = _s32(partition) + _s64(offset) + _s32(max_bytes)
    return (_s32(-1) + _s32(max_wait_ms) + _s32(min_bytes) + _s32(max_bytes) + b"\x00"
            + _karray([_kstr(topic) + _karray([part])]))


def _b64(raw):
    return base64.b64encode(raw).decode()


def _kafka_connect(host, port):
    """Resolve once, then connect to the literal. A hostname handed to create_connection resolves
    inside the call, so the address actually reached would not be the one reported back."""
    ip = socket.gethostbyname(host)
    return ip, _Kafka(ip, port)


def _fetch_record_bytes(raw: bytes) -> int:
    """Length of the record set in a Fetch v4 response, or -1 if the frame is too short to say.

    Only the trailing int32 is wanted, so this walks the fixed header rather than decoding records.
    Returns -1 rather than raising: the caller is a retry predicate, and a malformed frame there
    should end the wait, not crash the probe. The CHECK grades the bytes.
    """
    try:
        off = 4                                   # throttle_time_ms
        if struct.unpack_from(">i", raw, off)[0] != 1:
            return -1
        off += 4                                  # topics count
        name_len = struct.unpack_from(">h", raw, off)[0]
        off += 2 + name_len                       # topic name
        if struct.unpack_from(">i", raw, off)[0] != 1:
            return -1
        off += 4                                  # partitions count
        off += 4 + 2 + 8 + 8                      # partition, error, high_watermark, last_stable
        aborted = struct.unpack_from(">i", raw, off)[0]
        off += 4 + (aborted * 16 if aborted > 0 else 0)
        return struct.unpack_from(">i", raw, off)[0]
    except (struct.error, IndexError):
        return -1


def _kafka_setup(brokers, topic, partitions, replication, budget_s=240) -> dict:
    """Handshake, create the topic ON THE CONTROLLER, and locate the partition leader.

    `brokers` is the WHOLE bootstrap list, and every one of them is tried, repeatedly, until
    `budget_s` runs out. Both halves of that are load-bearing and were learned the hard way:

      * A cluster MSK reports ACTIVE, with GetBootstrapBrokers already answering, does not
        necessarily have every broker accepting TCP yet. Measured: two identical runs against
        fresh clusters, one connected to b-2 immediately and the next timed out on it. A single
        5s attempt therefore decides the verdict by luck, and a timeout would be reported as
        "nothing there speaks Kafka" — a false data-plane verdict for a cluster that is merely
        still coming up.
      * A bootstrap list exists so a client can try several. Taking only the first broker throws
        away the redundancy the list is for.

    A cluster that answers on NO broker for the whole budget is a real finding, and the caller
    still gets one: every attempt is reported so the failure names what was tried.

    The request ORDER is forced by MSK 3.6: a CreateTopics sent to a
    broker that is not the controller returns NOT_CONTROLLER (41) and is NOT forwarded, so the
    topic never appears and the later Fetch reports an unknown topic. So metadata comes FIRST,
    purely to learn who the controller is, and the topic is created against that broker.
    """
    out = {"ok": False, "stage": "connect", "attempts": []}

    def _dial(h, p, budget=None):
        """Connect, retrying until `budget` runs out. A broker that is up but not yet accepting
        is the normal state moments after ACTIVE, so one refused connect must not end the run."""
        # CLAMPED to the one deadline, not merely derived from the same number. Computing a local
        # budget and never consulting `overall_deadline` is how a nested wait outlives its parent: a
        # dial starting just before the deadline still blocked for its own full budget past it, so
        # total setup time could exceed `budget_s` by roughly budget_s/3 + 10s while
        # `_budget_from_context` reserves only 15s — reintroducing the Sandbox.Timedout this
        # budgeting exists to prevent.
        end = min(
            overall_deadline,
            time.monotonic() + (budget if budget is not None else max(10.0, budget_s / 3)),
        )
        last = None
        while True:
            try:
                return _Kafka(socket.gethostbyname(h), p)
            except (OSError, socket.timeout) as exc:
                last = exc
                if time.monotonic() >= end:
                    raise last
                time.sleep(2)

    # ONE deadline for the whole of _kafka_setup, not one per phase, so the worst case stays inside
    # budget_s.
    overall_deadline = time.monotonic() + budget_s

    # --- bootstrap: first broker that answers wins ---------------------------------------
    conn = api = bootstrap_meta = None
    while conn is None and time.monotonic() < overall_deadline:
        for host, port in brokers:
            try:
                ip = socket.gethostbyname(host)
            except OSError as exc:
                out["attempts"].append(f"{host}: resolve {type(exc).__name__}: {exc}")
                continue
            try:
                candidate = _Kafka(ip, port)
            except (OSError, socket.timeout) as exc:
                out["attempts"].append(f"{host}[{ip}]:{port} connect {type(exc).__name__}: {exc}")
                continue
            try:
                api = candidate.call(18, 0, 11, _api_versions_body())
                bootstrap_meta = candidate.call(3, 1, 12, _metadata_body(topic))
                conn, out["ip"], out["host"] = candidate, ip, host
                good_host, good_port = host, port
                break
            except (OSError, socket.timeout, ConnectionError, ValueError) as exc:
                candidate.close()
                out["attempts"].append(f"{host}[{ip}]:{port} io {type(exc).__name__}: {exc}")
        if conn is None:
            time.sleep(2)
    if conn is None:
        out["error"] = (f"no bootstrap broker answered within {budget_s}s "
                        f"({len(out['attempts'])} attempts)")
        return out
    conn.close()
    out["api_versions"] = _b64(api)
    out["bootstrap_metadata"] = _b64(bootstrap_meta)

    try:
        parsed = _parse_metadata_v1(bootstrap_meta)
    except Exception as exc:  # noqa: BLE001 — a return value, never a raise
        out["stage"] = "framing"
        out["error"] = f"bootstrap metadata did not parse: {type(exc).__name__}: {exc}"
        return out
    controller = parsed["brokers"].get(parsed["controller"])
    out["controller"] = controller
    if not controller:
        out["stage"] = "framing"
        out["error"] = (f"metadata names controller {parsed['controller']!r}, which is not in its "
                        f"own broker list {sorted(parsed['brokers'])!r}")
        return out

    # --- the controller: create the topic ------------------------------------------------
    try:
        cconn = _dial(controller["host"], controller["port"])
    except (OSError, socket.timeout) as exc:
        out["stage"] = "connect"
        out["error"] = f"controller {controller!r} unreachable: {type(exc).__name__}: {exc}"
        return out
    try:
        create = cconn.call(19, 0, 13, _create_topics_body(topic, partitions, replication))
    except (OSError, socket.timeout, ConnectionError, ValueError) as exc:
        out["stage"] = "io"
        out["error"] = f"CreateTopics on controller: {type(exc).__name__}: {exc}"
        return out
    finally:
        cconn.close()
    out["create_topics"] = _b64(create)

    def _leader_has_topic(node) -> bool:
        """Does the broker we are about to PRODUCE TO itself report the topic?

        Asking the bootstrap broker is not enough. The
        controller creates the topic and the record reaches the other brokers ASYNCHRONOUSLY, so
        metadata read from broker A names broker B as partition leader while B has not applied it
        yet. Producing inside that window returns UNKNOWN_TOPIC_OR_PARTITION (3) from B, and the
        check grades that as "a broker that accepts the connection and is not storing records" — a
        false data-plane verdict manufactured by our own sequencing.

        Measured against Kafka 3.7 with a 2-broker cluster: _kafka_setup returned in 0.04s with
        CreateTopics error 0 and the bootstrap broker already naming the OTHER broker as leader,
        while that broker still answered error 3; it agreed at t+1.05s. Reproduced on every run
        where the leader was not the bootstrap broker.
        """
        try:
            lconn = _dial(node["host"], node["port"], budget=10)
        except (OSError, socket.timeout):
            return False
        try:
            lmeta = lconn.call(3, 1, 15, _metadata_body(topic))
        except (OSError, socket.timeout, ConnectionError, ValueError):
            return False
        finally:
            lconn.close()
        try:
            lparsed = _parse_metadata_v1(lmeta)
        except Exception:  # noqa: BLE001 — a probe, never a raise
            return False
        for t in lparsed["topics"]:
            if t["error"] != 0:
                return False
            for p in t["partitions"]:
                if p["partition"] == 0 and p["leader"] in lparsed["brokers"]:
                    return True
        return False

    # --- re-read metadata: the partition leader only exists after the topic does ---------
    # Leader election is not instantaneous, so this polls rather than assuming the first answer.
    leader, meta = None, bootstrap_meta
    while time.monotonic() < overall_deadline:
        try:
            mconn = _dial(good_host, good_port)
        except (OSError, socket.timeout) as exc:
            out["stage"] = "connect"
            out["error"] = f"re-reading metadata: {type(exc).__name__}: {exc}"
            return out
        try:
            meta = mconn.call(3, 1, 14, _metadata_body(topic))
        except (OSError, socket.timeout, ConnectionError, ValueError) as exc:
            out["stage"] = "io"
            out["error"] = f"re-reading metadata: {type(exc).__name__}: {exc}"
            return out
        finally:
            mconn.close()
        try:
            reparsed = _parse_metadata_v1(meta)
        except Exception as exc:  # noqa: BLE001
            out["stage"] = "framing"
            out["metadata"] = _b64(meta)
            out["error"] = f"metadata did not parse: {type(exc).__name__}: {exc}"
            return out
        candidate = None
        for t in reparsed["topics"]:
            for p in t["partitions"]:
                if p["partition"] == 0 and p["leader"] in reparsed["brokers"]:
                    candidate = reparsed["brokers"][p["leader"]]
        if candidate and _leader_has_topic(candidate):
            leader = candidate
            break
        time.sleep(3)

    out["metadata"] = _b64(meta)
    if leader is None:
        # NOT ok. Returning ok=True with leader=None let the caller silently fall back to the first
        # bootstrap broker and then grade whatever that broker answered — so a topic whose leader
        # never became ready was reported as a Produce/Fetch defect against an arbitrary broker
        # that was never claimed to be the leader.
        out["stage"] = "leader"
        out["error"] = (
            f"CreateTopics({topic!r}) was accepted, but no broker reported a ready leader for "
            f"partition 0 within {budget_s:.0f}s — so there is no broker this check is entitled "
            f"to produce to"
        )
        return out
    out["leader"] = leader
    out["ok"] = True
    out["stage"] = None
    return out


def _kafka_roundtrip(host, port, topic, records, budget_s=90) -> dict:
    """Produce a batch to the partition leader and fetch it back. Raw responses returned.

    `records` arrive as [[key_b64|null, value_b64|null], ...] so a NULL and an EMPTY key are
    distinguishable in transit — collapsing them in the transport would defeat the assertion.
    """
    decoded = []
    for k, v in records:
        key = None if k is None else base64.b64decode(k)
        val = None if v is None else base64.b64decode(v)
        decoded.append((key, val))
    batch = _record_batch([_record(k, v, offset_delta=i) for i, (k, v) in enumerate(decoded)])

    try:
        ip = socket.gethostbyname(host)
    except OSError as exc:
        return {"ok": False, "stage": "resolve", "host": host,
                "error": f"{type(exc).__name__}: {exc}"}
    # Same retry as the bootstrap: the partition leader is a broker too, and a leader that has just
    # been elected is not necessarily accepting yet.
    conn, last, end = None, None, time.monotonic() + budget_s
    while conn is None:
        try:
            # The caller's budget bounds the READS too, not just this connect loop. Left at the
            # default the connection's deadline expires 30s after CONNECT, i.e. before the fetch
            # retry below finishes, and `_remaining()` then raises inside a healthy cluster that is
            # merely slow to advance the high watermark — returned as stage "io", a false
            # data-plane failure.
            # What REMAINS of the budget, not a fresh copy of it. `_Kafka` starts its aggregate
            # read deadline at construction, so handing it the full budget after a connect loop that
            # already consumed part of one lets total time approach 2 * budget_s.
            conn = _Kafka(ip, port, budget_s=max(1.0, end - time.monotonic()))
        except (OSError, socket.timeout) as exc:
            last = exc
            if time.monotonic() >= end:
                return {"ok": False, "stage": "connect", "ip": ip,
                        "errno": getattr(last, "errno", None),
                        "error": f"leader {host}[{ip}]:{port} never accepted: "
                                 f"{type(last).__name__}: {last}"}
            time.sleep(2)
    try:
        produce = conn.call(0, 3, 21, _produce_body(topic, 0, batch))
        # Even with acks=-1, re-read briefly until the fetch is non-empty. Belt and braces: it
        # keeps "the replicas have not caught up yet" distinguishable from "the write was never
        # stored", which are different findings and would otherwise share one empty response.
        fetch = None
        fetch_deadline = time.monotonic() + 30
        while True:
            fetch = conn.call(1, 4, 22, _fetch_body(topic, 0, 0))
            # Key on the RECORD SET length, decoded from the response, not on the frame length. A
            # Fetch v4 frame carrying ZERO records is already ~44 bytes before the topic name, so a
            # `len(fetch) > 40` threshold is true on the first iteration and the retry never ran —
            # dead code under a comment claiming otherwise.
            if _fetch_record_bytes(fetch) > 0 or time.monotonic() >= fetch_deadline:
                break
            time.sleep(2)
        # A fetch AT the log end offset — exactly where a caught-up polling consumer sits — must
        # be an EMPTY record set with NO error. "there is nothing there yet" and "you asked
        # something illegal" are different answers, and Kafka draws the line at the log end
        # rather than past it. MEASURED against Kafka 3.7 with these four records:
        #     offset 3 -> error 0, records; offset 4 (== log end) -> error 0, EMPTY, hwm 4;
        #     offset 5 and 1004         -> error 1 OFFSET_OUT_OF_RANGE, hwm -1.
        # So the offset must be the log end and not an arbitrary distance past it: asking for
        # end+1000 is the ILLEGAL case, and asserting the empty-record-set answer against it
        # graded MSK for a contract Kafka does not have.
        #
        # len(decoded) IS the log end here because the topic is created fresh under a per-run
        # unique name and this is its only produce. If that ever stops holding, this fetch lands
        # mid-log and the assertion fails loudly rather than passing vacuously.
        at_end = conn.call(1, 4, 23, _fetch_body(topic, 0, len(decoded), max_wait_ms=500))
    except (OSError, socket.timeout, ConnectionError, ValueError) as exc:
        return {"ok": False, "stage": "io", "ip": ip, "error": f"{type(exc).__name__}: {exc}"}
    finally:
        conn.close()
    return {"ok": True, "ip": ip, "produce": _b64(produce), "fetch": _b64(fetch),
            "fetch_at_log_end": _b64(at_end), "sent_batch": _b64(batch)}
'''

_LOCAL_NS: dict = {}


def _local_client() -> dict:
    """Compile _HANDLER_SRC in this process, on the in-VPC runner, and return its namespace."""
    if not _LOCAL_NS:
        exec(compile(_HANDLER_SRC, "<kafka-codec>", "exec"), _LOCAL_NS)  # noqa: S102
    return _LOCAL_NS


def _dp_fail(msg: str) -> AssertionError:
    """The data-plane FAIL, returned rather than raised so a call site keeps `from exc` chaining."""
    return AssertionError(f"{DATAPLANE_MARKER}: {msg}")


# Returned by _cluster_endpoint when node info never populated, distinct from (None, None) so a
# wait that ran out is never graded as a data-plane gap.
_NODE_INFO_TIMEOUT = object()


def _fault_base(code: str) -> str:
    """Strip the modeled Fault/Exception suffix so error codes compare on their base."""
    for suffix in ("Exception", "Fault"):
        if code and code.endswith(suffix) and len(code) > len(suffix):
            return code[: -len(suffix)]
    return code


def _code_of(exc: ClientError) -> str:
    """The error code with its modelled suffix stripped; compare only against base forms."""
    return _fault_base(exc.response.get("Error", {}).get("Code") or "")


def _msg_of(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Message") or str(exc)


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll(probe, predicate, *, timeout_s: float, interval_s: float):
    """Poll `probe` until `predicate`; return the last observation, or None on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            return None
        time.sleep(interval_s)


def _paginate(client, op: str, key: str, **kwargs):
    """Every page of `op`, flattened on `key`."""
    try:
        pager = client.get_paginator(op)
    except Exception:  # noqa: BLE001 — no paginator modeled; fall back to one call
        return getattr(client, op)(**kwargs).get(key, [])
    out = []
    for page in pager.paginate(**kwargs):
        out.extend(page.get(key, []))
    return out


# MSK error codes, in the base form _code_of yields.
#   _MSK_GONE        the cluster is not there (already deleted). Never an error in its own right.
#   _MSK_NOT_READY   the cluster exists but broker endpoints have not been published yet.
#   _MSK_NO_CAPACITY MSK will not place the brokers now.
_MSK_GONE = frozenset({"NotFound", "ResourceNotFound"})
_MSK_NOT_READY = frozenset({"BadRequest", "Conflict", "NotFound"})
_MSK_NO_CAPACITY = frozenset({"TooManyRequests", "ServiceUnavailable"})


def _network(ctx, ec2, ports=(_KAFKA_PORT,)) -> dict:
    """The run network's private subnets in two zones and a security group of this run's own
    admitting only the in-VPC runner on ``ports``."""
    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-kdp-sg-"),
        Description="sim2real msk data plane, in-VPC runner only",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MANAGED_TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id, IpPermissions=[ctx.private_ingress(port) for port in ports])
    return {"vpc_id": net.vpc_id, "subnet_ids": net.private_subnet_ids[:2], "sg_id": sg_id}


# EC2 network teardown waits for AWS-managed ENIs to leave before it deletes. A load balancer,
# directory, endpoint, cluster, function or instance in this VPC deletes ASYNCHRONOUSLY: its delete
# returns while its ENIs still sit in the subnet / security group, so an immediate DeleteSubnet /
# DeleteSecurityGroup / DeleteVpc fails with DependencyViolation. So wait (bounded) for the
# resource's ENIs to go, retry DependencyViolation inside the same window, and raise a final failure
# naming the ENIs still attached; every other error propagates. The window is shared by all of one
# check's network deletes.
_NET_TEARDOWN_S = 630.0
_NET_ENI_FILTER = {"VpcId": "vpc-id", "SubnetId": "subnet-id", "GroupId": "group-id"}
_NET_DEADLINES: dict = {}


def _delete_net(client, op, **ident):
    import time as _time

    from botocore.exceptions import ClientError as _ClientError

    held = _NET_DEADLINES.get(id(client))
    if held is None or held[0] is not client:
        held = _NET_DEADLINES[id(client)] = (client, _time.monotonic() + _NET_TEARDOWN_S)
    deadline = held[1]
    flt = [{"Name": _NET_ENI_FILTER[k], "Values": [v]} for k, v in ident.items() if k in _NET_ENI_FILTER]
    while _net_enis(client, flt) and _time.monotonic() < deadline:
        _time.sleep(10)
    while True:
        try:
            return getattr(client, op)(**ident)
        except _ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "DependencyViolation":
                raise
            if _time.monotonic() >= deadline:
                # Same exception type and code, so a caller catching ClientError still collects it.
                raise type(exc)(
                    {**exc.response, "Error": {**exc.response.get("Error", {}), "Message": (
                        f"{op}({ident}): DependencyViolation after {_NET_TEARDOWN_S}s; "
                        f"ENIs still attached: {_net_enis(client, flt)}"
                    )}},
                    exc.operation_name,
                ) from exc
        _time.sleep(10)


def _net_enis(client, flt):
    from botocore.exceptions import ClientError as _ClientError

    if not flt:
        return []
    try:
        enis = client.describe_network_interfaces(Filters=flt)["NetworkInterfaces"]
    except _ClientError:
        return []  # a diagnostic only: the delete itself still reports its own failure
    return [f"{e['NetworkInterfaceId']}:{e.get('InterfaceType') or e.get('Description', '')[:40]}" for e in enis]


# Kafka encodes NULL as varint length -1 and EMPTY as length 0; a broker that conflates them still
# returns a plausible fetch response.
_RECORDS = [
    (None, b"sim2real-value-0"),         # null key, non-empty value
    (b"sim2real-key-1", b""),            # present key, EMPTY value (not null)
    (b"", b"sim2real-value-2"),          # EMPTY key (not null), non-empty value
    (b"sim2real-key-3", None),           # present key, NULL value — a tombstone
]

_ERR_NONE = 0
_ERR_TOPIC_ALREADY_EXISTS = 36

# API keys the round trip uses; their absence from ApiVersions means the broker cannot serve it.
_REQUIRED_API_KEYS = {0: "Produce", 1: "Fetch", 3: "Metadata", 19: "CreateTopics"}


def _u16(raw: bytes, off: int) -> int:
    return struct.unpack_from(">h", raw, off)[0]


def _u32(raw: bytes, off: int) -> int:
    return struct.unpack_from(">i", raw, off)[0]


def _u64(raw: bytes, off: int) -> int:
    return struct.unpack_from(">q", raw, off)[0]


def _assert_api_versions(source: str, raw: bytes) -> None:
    """ApiVersions v0: error_code int16, then [api_key int16, min int16, max int16]."""
    assert len(raw) >= 6, (
        f"[{source}] ApiVersions response is {len(raw)} bytes, too short to hold an error code and "
        f"an array: {raw[:32]!r}"
    )
    err = _u16(raw, 0)
    assert err == _ERR_NONE, (
        f"[{source}] ApiVersions returned error_code={err}; a broker that cannot describe its own "
        f"supported versions is not speaking the Kafka protocol"
    )
    count = _u32(raw, 2)
    assert 0 < count < 1000, (
        f"[{source}] ApiVersions advertises {count} api keys, which is not a plausible count"
    )
    advertised = {}
    off = 6
    for _ in range(count):
        if off + 6 > len(raw):
            break
        advertised[_u16(raw, off)] = (_u16(raw, off + 2), _u16(raw, off + 4))
        off += 6
    missing = {k: n for k, n in _REQUIRED_API_KEYS.items() if k not in advertised}
    assert not missing, (
        f"[{source}] ApiVersions does not advertise {missing!r}; the round trip below cannot be "
        f"served. Advertised keys: {sorted(advertised)!r}"
    )
    for key, name in _REQUIRED_API_KEYS.items():
        lo, hi = advertised[key]
        assert lo <= hi, (
            f"[{source}] {name} (api key {key}) advertises min_version={lo} above "
            f"max_version={hi}, which is not a usable range"
        )


def _assert_create_topics(source: str, raw: bytes, topic: str) -> None:
    """CreateTopics v0: [topic string, error_code int16]; TOPIC_ALREADY_EXISTS is accepted."""
    assert len(raw) >= 4, (
        f"[{source}] CreateTopics response is {len(raw)} bytes: {raw[:32]!r}"
    )
    count = _u32(raw, 0)
    assert count == 1, f"[{source}] asked to create 1 topic, response describes {count}"
    name_len = _u16(raw, 4)
    name = raw[6:6 + name_len].decode(errors="replace")
    assert name == topic, (
        f"[{source}] CreateTopics response names topic {name!r}, not the {topic!r} requested"
    )
    err = _u16(raw, 6 + name_len)
    assert err in (_ERR_NONE, _ERR_TOPIC_ALREADY_EXISTS), (
        f"[{source}] CreateTopics({topic!r}) returned error_code={err}"
    )


def _graded_parse(source: str, what: str):
    """Context manager turning a parse error over broker bytes into a marked data-plane failure.

    A corrupt length past the fixed-header guard would otherwise escape as an environment error.
    """
    from contextlib import contextmanager

    @contextmanager
    def _cm():
        try:
            yield
        except (struct.error, IndexError, UnicodeDecodeError) as exc:
            raise AssertionError(
                f"{DATAPLANE_MARKER}: [{source}] the {what} response could not be parsed past its "
                f"fixed header — a length or count field points outside the frame "
                f"({type(exc).__name__}: {exc})"
            ) from exc

    return _cm()


def _require_frame(source: str, raw: bytes, need: int, what: str) -> None:
    """A response too short to parse is a data-plane failure, not a crash."""
    assert len(raw) >= need, (
        f"{DATAPLANE_MARKER}: [{source}] the {what} response is {len(raw)} bytes, too short to "
        f"hold even its fixed header ({need} bytes): {raw[:64]!r}"
    )


def _assert_produce(source: str, raw: bytes, topic: str, n_records: int) -> int:
    """Produce v3: [topic, [partition int32, error_code int16, base_offset int64]], throttle int32.

    Returns the base offset, which the fetch below reads from.
    """
    # responses count(4) + name len(2) + partitions count(4) + partition(4) + error(2) + offset(8)
    _require_frame(source, raw, 24, "Produce")
    with _graded_parse(source, "Produce"):
        return _parse_produce(source, raw, topic)


def _parse_produce(source: str, raw: bytes, topic: str) -> int:
    count = _u32(raw, 0)
    assert count == 1, f"[{source}] produced to 1 topic, response describes {count}"
    name_len = _u16(raw, 4)
    name = raw[6:6 + name_len].decode(errors="replace")
    assert name == topic, f"[{source}] Produce response names topic {name!r}, not {topic!r}"
    off = 6 + name_len
    nparts = _u32(raw, off)
    assert nparts == 1, f"[{source}] produced to 1 partition, response describes {nparts}"
    off += 4
    partition = _u32(raw, off)
    err = _u16(raw, off + 4)
    base_offset = _u64(raw, off + 6)
    assert partition == 0, f"[{source}] Produce response is for partition {partition}, not 0"
    assert err == _ERR_NONE, (
        f"[{source}] Produce({topic!r}) returned error_code={err}. A broker that accepts the "
        f"connection and rejects a well-formed v2 RecordBatch is not storing records — note the "
        f"batch is CRC-32C checksummed, so error 2 (CORRUPT_MESSAGE) here would mean the "
        f"checksum, not the payload"
    )
    assert base_offset >= 0, (
        f"[{source}] Produce returned base_offset={base_offset}; an accepted write must land at a "
        f"real offset"
    )
    return base_offset


def _decode_fetch_records(source: str, raw: bytes, topic: str) -> tuple[list, int]:
    """Every (key, value) pair in a Fetch v4 response, plus the high watermark.

    Decoded on raw bytes, because the null-versus-empty distinction is the subject.
    """
    # throttle(4) + topics(4) + name len(2) + partitions(4) + partition(4) + error(2)
    # + high_watermark(8) + last_stable(8) + aborted count(4) + records len(4)
    _require_frame(source, raw, 44, "Fetch")
    with _graded_parse(source, "Fetch"):
        return _parse_fetch_records(source, raw, topic)


def _parse_fetch_records(source: str, raw: bytes, topic: str) -> tuple[list, int]:
    off = 4  # throttle_time_ms
    count = _u32(raw, off)
    off += 4
    assert count == 1, f"[{source}] Fetch response describes {count} topics, expected 1"
    name_len = _u16(raw, off)
    name = raw[off + 2:off + 2 + name_len].decode(errors="replace")
    assert name == topic, f"[{source}] Fetch response names topic {name!r}, not {topic!r}"
    off += 2 + name_len
    nparts = _u32(raw, off)
    off += 4
    assert nparts == 1, f"[{source}] Fetch response describes {nparts} partitions, expected 1"
    _partition = _u32(raw, off)
    err = _u16(raw, off + 4)
    high_watermark = _u64(raw, off + 6)
    last_stable = _u64(raw, off + 14)  # noqa: F841 — v4 field, read to advance the offset
    off += 22
    naborted = _u32(raw, off)
    off += 4
    if naborted > 0:
        off += naborted * 16
    assert err == _ERR_NONE, (
        f"[{source}] Fetch({topic!r}) returned error_code={err}"
    )
    records_len = _u32(raw, off)
    off += 4
    blob = raw[off:off + max(records_len, 0)]

    pairs = []
    pos = 0
    while pos + 61 <= len(blob):
        batch_len = struct.unpack_from(">i", blob, pos + 8)[0]
        # A claimed length below the fixed v2 batch header cannot be indexed safely.
        if batch_len < 49:
            break
        body = blob[pos + 12:pos + 12 + batch_len]
        if len(body) < batch_len:
            break  # a partial trailing batch is legal in a fetch response; stop, do not guess
        magic = body[4]
        assert magic == 2, (
            f"[{source}] fetched a RecordBatch with magic={magic}; this check produces v2 batches "
            f"and a broker that answers in a different format is not round-tripping what it was "
            f"given"
        )
        stored_crc = struct.unpack_from(">I", body, 5)[0]
        computed = _local_client()["_crc32c"](body[9:])
        assert stored_crc == computed, (
            f"[{source}] fetched batch CRC-32C is {stored_crc:#010x} but its own bytes compute "
            f"{computed:#010x}; the broker returned a batch that fails its own checksum"
        )
        rb = io.BytesIO(body[9:])
        rb.read(2 + 4 + 8 + 8 + 8 + 2 + 4)
        nrec = struct.unpack(">i", rb.read(4))[0]
        read_varint = _local_client()["_read_varint"]
        for _ in range(nrec):
            read_varint(rb)      # record length
            rb.read(1)           # attributes
            read_varint(rb)      # timestamp delta
            read_varint(rb)      # offset delta
            klen = read_varint(rb)
            key = None if klen < 0 else rb.read(klen)
            vlen = read_varint(rb)
            val = None if vlen < 0 else rb.read(vlen)
            read_varint(rb)      # header count
            pairs.append((key, val))
        pos += 12 + batch_len
    return pairs, high_watermark


def _assert_roundtrip(source: str, result: dict, topic: str) -> None:
    """Every assertion about the data plane, on raw response bytes."""
    produce_raw = base64.b64decode(result["produce"])
    fetch_raw = base64.b64decode(result["fetch"])
    at_end_raw = base64.b64decode(result["fetch_at_log_end"])

    base_offset = _assert_produce(source, produce_raw, topic, len(_RECORDS))
    pairs, high_watermark = _decode_fetch_records(source, fetch_raw, topic)

    assert pairs, (
        f"[{source}] Produce was accepted at base_offset={base_offset} but Fetch from offset 0 "
        f"returned no records at all, with high_watermark={high_watermark}. A broker that "
        f"acknowledges a write and cannot read it back is not a data plane.\n"
        f"  NOTE a high watermark of 0 alongside an accepted produce is the signature of records "
        f"written but not yet REPLICATED — consumers may only read up to the high watermark — so "
        f"check the produce used acks=-1 before reading this as a fidelity defect.\n"
        f"  produce response: {result['produce'][:200]}\n"
        f"  fetch response  : {result['fetch'][:200]}\n"
        f"  batch we sent   : {result.get('sent_batch','')[:200]}"
    )
    # Byte-exact, and NULL is not EMPTY.
    assert pairs == _RECORDS, (
        f"[{source}] the fetched records are not the produced records.\n"
        f"  produced: {_RECORDS!r}\n"
        f"  fetched : {pairs!r}\n"
        f"Kafka encodes a null key/value as varint -1 and an empty one as 0. Returning b'' where "
        f"None was written (or the reverse) is the single most consequential record-format defect, "
        f"because every consumer's tombstone handling depends on the difference"
    )
    assert high_watermark >= len(_RECORDS), (
        f"[{source}] high watermark is {high_watermark} after producing {len(_RECORDS)} records; "
        f"the log end offset must account for every accepted write"
    )

    # At the log end the answer is an EMPTY record set with no error (where a caught-up consumer
    # polls); only an offset past the log end is OFFSET_OUT_OF_RANGE.
    at_end, at_end_hwm = _decode_fetch_records(f"{source}/at-log-end", at_end_raw, topic)
    assert at_end == [], (
        f"[{source}] fetching at the log end offset {len(_RECORDS)} returned {len(at_end)} records "
        f"({at_end!r}) with high_watermark={at_end_hwm}; a caught-up consumer's fetch must succeed "
        f"with an EMPTY record set, not re-deliver the log"
    )


def _cluster_arn(created: dict) -> str:
    arn = created.get("ClusterArn")
    assert arn, f"CreateCluster returned no ClusterArn: {created!r}"
    return arn


def _cluster_state(kafka, arn: str):
    try:
        return kafka.describe_cluster(ClusterArn=arn)["ClusterInfo"].get("State")
    except ClientError as exc:
        if _code_of(exc) in _MSK_GONE:
            return None
        raise


_BOOTSTRAP_TIMEOUT = object()


def _bootstrap_brokers(ctx, kafka, arn: str):
    """The PLAINTEXT bootstrap string, or ``_BOOTSTRAP_TIMEOUT``.

    Endpoints not yet populated are provisioning latency, distinct from an ACTIVE cluster with none.
    """
    got = _poll(
        lambda: _bootstrap_once(kafka, arn),
        lambda s: bool(s),
        timeout_s=_budget_s(ctx, 300),
        interval_s=1,
    )
    if got is None:
        return _BOOTSTRAP_TIMEOUT
    return got


def _bootstrap_once(kafka, arn: str):
    try:
        return kafka.get_bootstrap_brokers(ClusterArn=arn).get("BootstrapBrokerString")
    except ClientError as exc:
        # Before the brokers are up MSK answers with a conflict rather than an empty string.
        if _code_of(exc) in _MSK_NOT_READY:
            return None
        raise


def _reachability_evidence(ec2, kafka, net: dict, arn: str) -> str:
    """Control-plane facts that decide whether an unreachable broker is our wiring or the target's.

    Read-only, gathered only on the failure path: SG rules, attached groups, broker subnets.
    """
    lines = []
    try:
        sg = _paginate(ec2, "describe_security_groups", "SecurityGroups",
                       GroupIds=[net["sg_id"]])[0]
        # Both directions: a missing egress rule is as fatal as a missing ingress one.
        for label, key in (("ingress", "IpPermissions"), ("egress", "IpPermissionsEgress")):
            perms = sg.get(key, [])
            if not perms:
                lines.append(f"    {label} NONE  <-- nothing may {'leave' if key.endswith('Egress') else 'enter'}")
            for perm in perms:
                pairs = [q.get("GroupId") for q in perm.get("UserIdGroupPairs", [])]
                lines.append(f"    {label} {perm.get('IpProtocol')} {perm.get('FromPort')}-"
                             f"{perm.get('ToPort')} groups={pairs} "
                             f"cidrs={[r.get('CidrIp') for r in perm.get('IpRanges', [])]}")
    except Exception as exc:  # noqa: BLE001 — diagnostics must never mask the real verdict
        lines.append(f"    (security group unreadable: {type(exc).__name__}: {exc})")
    try:
        info = kafka.describe_cluster(ClusterArn=arn)["ClusterInfo"]
        bng = info.get("BrokerNodeGroupInfo", {})
        lines.append(f"    MSK reports SecurityGroups={bng.get('SecurityGroups')!r} "
                     f"ClientSubnets={bng.get('ClientSubnets')!r}")
    except Exception as exc:  # noqa: BLE001
        lines.append(f"    (DescribeCluster unreadable: {type(exc).__name__}: {exc})")
    try:
        enis = _paginate(ec2, "describe_network_interfaces", "NetworkInterfaces",
                         Filters=[{"Name": "group-id", "Values": [net["sg_id"]]}])
        for e in enis:
            groups = [g.get("GroupId") for g in e.get("Groups", [])]
            lines.append(f"    eni {e.get('NetworkInterfaceId')} subnet={e.get('SubnetId')} "
                         f"ip={e.get('PrivateIpAddress')} sgs={groups} "
                         f"desc={(e.get('Description') or '')[:52]!r}")
    except Exception as exc:  # noqa: BLE001
        lines.append(f"    (ENIs unreadable: {type(exc).__name__}: {exc})")
    return "\n" + "\n".join(lines) if lines else " (no evidence gathered)"


def _all_brokers(bootstrap: str) -> list[tuple[str, int]]:
    """Every host:port in the bootstrap string; just after ACTIVE some may not accept yet."""
    out = []
    for hostport in bootstrap.split(","):
        entry = hostport.strip()
        assert ":" in entry, f"bootstrap broker {entry!r} is not host:port (from {bootstrap!r})"
        host, _, port = entry.rpartition(":")
        out.append((host, int(port)))
    assert out, f"bootstrap string named no broker: {bootstrap!r}"
    return out


#: How long teardown waits for the provisioned cluster to be gone, so its security group frees.
_CLUSTER_DELETE_S = 1100


def _delete_msk_cluster(kafka, arn: str):
    """DeleteCluster, then wait (bounded) until it is gone: its broker ENIs hold the security group
    until then. A deadline miss raises."""
    try:
        kafka.delete_cluster(ClusterArn=arn)
    except ClientError as exc:
        if _code_of(exc) not in _MSK_GONE:
            raise
        return
    deadline = time.monotonic() + _CLUSTER_DELETE_S
    while _cluster_state(kafka, arn) is not None:
        if time.monotonic() >= deadline:
            raise AssertionError(f"MSK cluster {arn} still present {_CLUSTER_DELETE_S}s after DeleteCluster")
        time.sleep(20)


@tags("axis:happy-path", "cap:c2", "cap:c3", "cap:c4", "concern:data-plane",
      "concern:representation", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """MSK brokers speak the Kafka protocol to an in-VPC client: produced records, including NULL
    versus EMPTY keys and values, fetch back byte-exact with a valid CRC-32C, the high watermark
    counts every write, and a fetch at the log end returns an empty record set."""
    kafka = ctx.client("kafka")
    ec2 = ctx.client("ec2")
    net = _network(ctx, ec2)
    # MSK rejects a broker count that is not a multiple of the client-subnet count, so the subnet
    # list drives the broker count rather than the other way round.
    subnets = sorted(net["subnet_ids"])[:_BROKERS]
    assert len(subnets) >= 1, f"the run network {net['vpc_id']} has no private subnet"

    cluster_name = ctx.unique_name("sim2real-behav-msk-invpc-")[:64]
    try:
        created = kafka.create_cluster(
            ClusterName=cluster_name,
            KafkaVersion=_KAFKA_VERSION,
            NumberOfBrokerNodes=len(subnets),
            BrokerNodeGroupInfo={
                "InstanceType": _BROKER_TYPE,
                "ClientSubnets": subnets,
                "SecurityGroups": [net["sg_id"]],
            },
            # PLAINTEXT and unauthenticated on purpose: TLS and SASL/IAM are separate concerns.
            EncryptionInfo={"EncryptionInTransit": {"ClientBroker": "PLAINTEXT",
                                                    "InCluster": True}},
            ClientAuthentication={"Unauthenticated": {"Enabled": True}},
            Tags={t["Key"]: t["Value"] for t in _MANAGED_TAGS},
        )
    except ClientError as exc:
        if _code_of(exc) not in _MSK_NO_CAPACITY:
            raise
        raise AssertionError(
            f"MSK cannot currently place {len(subnets)}x {_BROKER_TYPE} in {subnets!r}: "
            f"{_msg_of(exc)}",
        ) from exc
    arn = _cluster_arn(created)
    ctx.on_cleanup(lambda: _delete_msk_cluster(kafka, arn))
    assert created.get("State") in ("CREATING", "ACTIVE"), (
        f"create_cluster reported State={created.get('State')!r}, not 'CREATING'"
    )

    if _poll(
        lambda: _cluster_state(kafka, arn),
        lambda s: s == "ACTIVE",
        # MSK provisioning is slow; a target that provisions sooner ends the poll sooner.
        timeout_s=_budget_s(ctx, 2700),
        interval_s=2,
    ) is None:
        if _budget_spent(ctx):
            raise TimeoutError(f"MSK cluster {cluster_name} reaching ACTIVE: the run budget ended first; not graded")
        raise AssertionError(
            f"MSK cluster {cluster_name} did not reach ACTIVE within the bounded wait "
            f"(state={_cluster_state(kafka, arn)!r})",
        )

    bootstrap = _bootstrap_brokers(ctx, kafka, arn)
    if bootstrap is _BOOTSTRAP_TIMEOUT:
        if _budget_spent(ctx):
            raise TimeoutError(f"MSK cluster {cluster_name} returning a bootstrap broker string: the run budget ended first; not graded")
        raise AssertionError(
            f"MSK cluster {cluster_name} reached ACTIVE but GetBootstrapBrokers never returned a "
            f"broker string within the bounded wait",
        )
    if not bootstrap:
        raise _dp_fail(
            f"cluster {cluster_name} is ACTIVE but GetBootstrapBrokers returns no PLAINTEXT "
            f"broker string ({bootstrap!r}); without an address there is no data plane"
        )
    broker_list = _all_brokers(bootstrap)
    for _bhost, bport in broker_list:
        assert int(bport) > 0, (
            f"every PLAINTEXT bootstrap endpoint must carry a port, got {bport!r} "
            f"(from {bootstrap!r})"
        )
    broker_list = [ctx.endpoint_host(h, p) for h, p in broker_list]

    topic = ctx.unique_name("sim2real-topic-inv-")[:200]
    records = [
        [None if k is None else base64.b64encode(k).decode(),
         None if v is None else base64.b64encode(v).decode()]
        for k, v in _RECORDS
    ]

    local = _local_client()
    invpc = None
    invpc_setup = local["_kafka_setup"](
        broker_list, topic, 1, len(subnets), budget_s=_budget_s(ctx, 240))
    if invpc_setup.get("ok"):
        # Produce and fetch MUST go to the partition leader: with more than one broker the
        # bootstrap connection is often a follower, and NOT_LEADER_OR_FOLLOWER would read as a
        # data-plane defect when it is only a misdirected request.
        leader = invpc_setup.get("leader") or {"host": broker_list[0][0],
                                                "port": broker_list[0][1]}
        invpc = local["_kafka_roundtrip"](
            leader["host"], leader["port"], topic, records, budget_s=_budget_s(ctx, 90))

    if not (invpc or {}).get("ok"):
        if _budget_spent(ctx):
            raise TimeoutError(f"a Kafka produce/fetch round trip on cluster {cluster_name}: the run budget ended first; not graded")
        detail = (
            f"cluster {cluster_name} is ACTIVE and advertises {bootstrap!r}. "
            f"in-VPC setup: {invpc_setup!r}. in-VPC round trip: {invpc!r}."
            f"\n  estate at the moment of failure:"
            f"{_reachability_evidence(ec2, kafka, net, arn)}"
        )
        # A `framing`/`handler`/`dispatch` stage is a broken probe, not a data-plane defect.
        for stage_owner in (invpc, invpc_setup):
            stage = (stage_owner or {}).get("stage")
            if stage in ("framing", "handler", "dispatch"):
                raise AssertionError(
                    f"the in-VPC probe itself failed at stage {stage!r}, so the run has no "
                    f"verdict about the MSK data plane. This is a defect in the check, not in the "
                    f"target, and it must never be recorded as a data-plane verdict. {detail}"
                )
        raise _dp_fail(
            f"the MSK control plane provisioned {len(subnets)} brokers and advertised "
            f"{bootstrap!r}, but nothing there completes a Kafka produce/fetch from the in-VPC "
            f"runner. Brokers that cannot be spoken to are not a data plane. {detail}"
        )

    label = "runner-in-vpc"
    _assert_api_versions(label, base64.b64decode(invpc_setup["api_versions"]))
    _assert_create_topics(label, base64.b64decode(invpc_setup["create_topics"]), topic)
    _assert_roundtrip(label, invpc, topic)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)