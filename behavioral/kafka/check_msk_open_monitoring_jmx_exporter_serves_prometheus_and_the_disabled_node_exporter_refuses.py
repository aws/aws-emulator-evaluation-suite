"""msk-open-monitoring-jmx-exporter-serves-prometheus-and-the-disabled-node-exporter-refuses."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "msk-open-monitoring-jmx-exporter-serves-prometheus-and-the-disabled-node-exporter-refuses"
GROUP = 'native-dataplane'
SERVICES = ['kafka']

# PLAINTEXT, not TLS, and unauthenticated. The subject is whether a broker HONOURS a cluster
# Configuration; transit encryption and authentication are separate concerns with their own checks
# and folding them in here would report a handshake failure as a configuration finding.
_KAFKA_PORT = 9092
_API_VERSIONS_API_KEY = 18

# One broker per subnet is required — MSK rejects a NumberOfBrokerNodes that is not a multiple of
# the client-subnet count — and two is the floor for a default.replication.factor that means
# anything.
_BROKER_TYPE = "kafka.t3.small"
_KAFKA_VERSION = "3.9.x"
_BROKERS = 2

# The Prometheus exporter ports MSK open monitoring documents.
_JMX_EXPORTER_PORT = 11001
_NODE_EXPORTER_PORT = 11002
_EXPORTER_PATH = "/metrics"
# Every port the cluster's security group admits the runner on. 9092 is the Kafka listener the topic
# is created and produced to; the two exporter ports are the subject. Opened BEFORE any probe runs,
# so a refusal on 11002 is the BROKER's and never the security group's.
_PROBE_PORTS = (_KAFKA_PORT, _JMX_EXPORTER_PORT, _NODE_EXPORTER_PORT)

# How many partitions the observed topic gets. Explicit rather than derived from a Configuration:
# this check has no Configuration, and an explicit count is what makes the per-partition label
# assertion a statement about the exporter rather than about a default.
_TOPIC_PARTITIONS = 3
_RECORDS = 5

# MSK rejects a create it cannot place. Distinguished from a fidelity failure because "this region
# has no t3.small capacity right now" is not a statement about any target.
_MSK_NO_CAPACITY = frozenset({"TooManyRequests", "ServiceUnavailable", "InternalServerError"})

_FN_TIMEOUT_S = 300

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real", "Value": "kafka-dataplane"},
]


# A native data-plane FAIL marker, classified as a real fidelity failure BEFORE any connection-error
# or not-implemented pattern. Load-bearing because the failure messages below interpolate errno text
# and `Connection refused` / `timed out` would otherwise match a connection-error pattern themselves.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


# Real MSK brokers resolve only to addresses inside the cluster's own VPC, so the ops run on the
# in-VPC runner with kafka-python, the client a customer uses: the SASL/IAM handshake, the record
# format and the consumer-group protocol are the real ones. The handler makes no assertions and
# never raises; every failure is a return value asserted on in this file.

_HANDLER_SRC = r'''"""The MSK data-plane ops, run in this process on the in-VPC runner.

They make no assertions and never raise: every failure is a return value asserted on in the check.
"""
import base64, socket, ssl, struct, time, traceback


def _first_broker(bootstrap):
    host, _, port = bootstrap.split(",")[0].rpartition(":")
    return host, int(port)


def _tls_context():
    """TLS without verifying the broker's identity (SimParity CONTRACT.md, Artifact TLS)."""
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


def _tcp_ready(event):
    """ONE short TCP connect to the bootstrap endpoint, plus a TLS handshake.

    A single attempt with no internal retry: the caller polls it, so the wait is bounded by the
    check's deadline and every attempt appears in the run's output.
    """
    host, port = _first_broker(event["bootstrap"])
    t0 = time.monotonic()
    try:
        s = socket.create_connection((host, port), timeout=float(event.get("timeout_s", 10)))
    except Exception as exc:
        return {"ok": True, "connected": False, "seconds": round(time.monotonic() - t0, 2),
                "target": "%s:%s" % (host, port),
                "error": "%s: errno=%s %s" % (type(exc).__name__,
                                              getattr(exc, "errno", None), exc)}
    out = {"ok": True, "connected": True, "seconds": round(time.monotonic() - t0, 2),
           "target": "%s:%s" % (host, port), "peer": s.getpeername()[0]}
    if not event.get("tls", False):
        # The listener under test is PLAINTEXT, so there is no certificate to fetch. Wrapping it in
        # TLS anyway would leave a `tls_error` in the response that reads like a defect and is not
        # one; the check asserts on the hand-framed ApiVersions exchange instead.
        try:
            s.close()
        except Exception:
            pass
        return out
    try:
        ts = _tls_context().wrap_socket(s, server_hostname=host)
        out["tls_version"] = ts.version()
        ts.close()
    except Exception as exc:
        out["tls_error"] = "%s: %s" % (type(exc).__name__, exc)
        try:
            s.close()
        except Exception:
            pass
    return out


# ---- the hand-framed ApiVersions prober ------------------------------------------------------
#
# Hand-framed rather than driven through kafka-python because it is the ONE exchange that separates
# "a socket accepted" from "an Apache Kafka broker is behind it", and kafka-python collapses a
# non-Kafka peer into the same connection error as a closed port. The api-key table it returns is
# also the only place the broker states its own protocol surface.


def _frame(api_key, api_version, correlation_id, body, client_id="sim2real-cfg-probe"):
    """A Kafka request: INT32 length, then request header v1, then the body."""
    cid = client_id.encode()
    header = (struct.pack(">hhi", api_key, api_version, correlation_id)
              + struct.pack(">h", len(cid)) + cid)
    payload = header + body
    return struct.pack(">i", len(payload)) + payload


def _read_exactly(sock, n, deadline):
    buf = b""
    while len(buf) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("only %d of %d bytes arrived before the deadline" % (len(buf), n))
        sock.settimeout(left)
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("broker closed the connection after %d of %d bytes"
                                  % (len(buf), n))
        buf += chunk
    return buf


def _api_versions(event):
    """ApiVersions v0 straight at the PLAINTEXT listener, before any client library is involved.

    Returns raw fields only; every assertion lives in the check.
    """
    host, port = _first_broker(event["bootstrap"])
    deadline = time.monotonic() + float(event.get("timeout_s", 20))
    out = {"ok": False, "stage": "connect", "target": "%s:%s" % (host, port)}
    try:
        sock = socket.create_connection((host, port), timeout=15)
    except Exception as exc:
        out["error"] = "%s: errno=%s %s" % (type(exc).__name__, getattr(exc, "errno", None), exc)
        return out
    try:
        out["stage"] = "api_versions"
        sock.sendall(_frame(event["api_versions_api_key"], 0, 1, b""))
        (size,) = struct.unpack(">i", _read_exactly(sock, 4, deadline))
        assert 0 < size <= 8 << 20, "implausible response size %r" % (size,)
        payload = _read_exactly(sock, size, deadline)
        (corr,) = struct.unpack(">i", payload[:4])
        body = payload[4:]
        out["correlation_id"] = corr
        (err, count) = struct.unpack_from(">hi", body, 0)
        out["error_code"] = err
        off, versions = 6, {}
        for _ in range(max(0, count)):
            key, lo, hi = struct.unpack_from(">hhh", body, off)
            off += 6
            versions[key] = [lo, hi]
        out["n_api_keys"] = len(versions)
        out["api_keys"] = sorted(versions)
        out["ok"] = True
        out["stage"] = None
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
        out["traceback"] = traceback.format_exc()[-800:]
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return out


# ---- the real client ---------------------------------------------------------------------------


def _conn(event):
    """kafka-python connection kwargs. PLAINTEXT with no sasl_mechanism: the listener is
    unauthenticated on purpose (see _KAFKA_PORT). api_version_auto_timeout_ms is NOT a valid config
    for KafkaAdminClient in kafka-python 3.0.10 and raises KafkaConfigurationError, so it is never
    passed."""
    return {"bootstrap_servers": event["bootstrap"].split(","),
            "security_protocol": event.get("security_protocol", "PLAINTEXT"),
            "request_timeout_ms": int(event.get("request_timeout_ms", 60000))}


def _connect_errors():
    """Only the errors a not-yet-accepting broker actually raises. Deliberately NOT `Exception`: a
    KafkaConfigurationError is deterministic and retrying it burns the whole budget to reach the
    same answer. Resolved by NAME because the names moved — `NoBrokersAvailable` does not exist in
    kafka-python 3.0.10."""
    import kafka.errors as ke
    wanted = ("KafkaConnectionError", "KafkaTimeoutError", "MetadataEmptyBrokerList",
              "NodeNotReadyError", "NoBrokersAvailable")
    found = tuple(getattr(ke, n) for n in wanted if hasattr(ke, n))
    assert len(found) >= 2, "kafka.errors exposes none of %r" % (wanted,)
    return found + (OSError,)


def _retry(fn, budget_s):
    """Call fn() until it stops raising a CONNECTION error or budget_s runs out. Every attempt is
    reported so a genuine failure names what was tried."""
    end = time.monotonic() + budget_s
    attempts = []
    while True:
        try:
            return fn(), attempts
        except _connect_errors() as exc:
            attempts.append("%s: %s" % (type(exc).__name__, exc))
            if time.monotonic() >= end:
                raise
            time.sleep(5)


def _kafka_ready(event):
    """ONE short attempt at a real Kafka ADMIN PROTOCOL call. A completed TCP handshake is not
    enough: after tcp_ready succeeds, KafkaAdminClient can still connect and then have its first
    request time out. The operation is a METADATA fetch (list_topics), deliberately not
    describe_cluster — kafka-python 3.0.10's describe_cluster() raises KeyError 'endpoint_type'
    against MSK Serverless, which is a client/broker incompatibility, not a readiness signal."""
    from kafka.admin import KafkaAdminClient
    t0 = time.monotonic()
    try:
        admin = KafkaAdminClient(**dict(_conn(event), request_timeout_ms=20000))
    except Exception as exc:
        return {"ok": True, "serving": False, "phase": "connect",
                "seconds": round(time.monotonic() - t0, 2),
                "error": "%s: %s" % (type(exc).__name__, exc)}
    try:
        topics = admin.list_topics()
        return {"ok": True, "serving": True, "seconds": round(time.monotonic() - t0, 2),
                "n_topics": len(topics)}
    except Exception as exc:
        return {"ok": True, "serving": False, "phase": "describe",
                "seconds": round(time.monotonic() - t0, 2),
                "error": "%s: %s" % (type(exc).__name__, exc)}
    finally:
        try:
            admin.close()
        except Exception:
            pass


def _admin(event, budget_s):
    """Create `topic` over the native admin protocol with the mechanism the caller names, then read
    the broker's own view back.

    `refusal_expected` inverts the CONNECT handling only: when the caller expects the mechanism to
    be refused, a connect failure is the RESULT and is reported with its class and message rather
    than retried to the end of the budget. Nothing else changes, so the two arms issue the
    identical CreateTopics.
    """
    from kafka.admin import (ConfigResource, ConfigResourceType, KafkaAdminClient, NewTopic)
    from kafka.errors import TopicAlreadyExistsError
    out = {"ok": False, "stage": "connect", "sasl_mechanism": event.get("sasl_mechanism")}
    budget = 20 if event.get("refusal_expected") else budget_s
    try:
        admin, out["connect_attempts"] = _retry(lambda: KafkaAdminClient(**_conn(event)), budget)
    except Exception as exc:
        out["connect_failed"] = True
        out["error_class"] = type(exc).__name__
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
        out["kafka_errno"] = getattr(exc, "errno", None)
        return out
    try:
        out["stage"] = "create_topic"
        topic = event["topic"]

        def _create():
            try:
                # -1 for either value is the Apache Kafka sentinel for "use the broker default",
                # and passing it is the whole point of this check.
                admin.create_topics([NewTopic(
                    name=topic, num_partitions=int(event.get("partitions", -1)),
                    replication_factor=int(event.get("replication", -1)),
                    topic_configs=event.get("topic_configs") or None)])
            except TopicAlreadyExistsError:
                out["already_existed"] = True

        try:
            _, out["create_attempts"] = _retry(_create, min(budget, 180))
        except Exception as exc:
            out["create_failed"] = True
            out["error_class"] = type(exc).__name__
            out["error"] = "%s: %s" % (type(exc).__name__, exc)
            out["kafka_errno"] = getattr(exc, "errno", None)
            return out
        # CreateTopicsResponse only says the broker ACCEPTED the create. describe_topics is a
        # DIRECT query and is the reliable witness; list_topics() reads the client's CACHED
        # metadata and can return [] for a topic that exists.
        out["stage"] = "wait_for_topics"
        try:
            admin.wait_for_topics([topic], timeout_ms=int(event.get("topic_wait_ms", 60000)))
            out["topic_ready"] = True
        except Exception as exc:
            out["topic_ready"] = False
            out["wait_for_topics_error"] = "%s: %s" % (type(exc).__name__, exc)
        # DescribeTopics is a DIRECT query for this topic; list_topics() reads the client's CACHED
        # metadata and can return [] for a topic that exists. The
        # per-partition replica list comes from here too, which is what makes the
        # default.replication.factor leg gradeable at all.
        out["stage"] = "describe_topics"
        described = admin.describe_topics(topics=[topic])
        # kafka-python 3.0.10's MetadataResponse dict carries `partition_index` and
        # `replica_nodes` per partition (protocol/old/metadata.py), not `partition`/`replicas` —
        # the latter keys are always absent, so a >1-partition topic made sorted() compare None
        # to None and raise TypeError before any real assertion ran.
        out["described"] = [
            {"name": t.get("name"), "error_code": t.get("error_code"),
             "n_partitions": len(t.get("partitions") or []),
             "partition_ids": sorted(p.get("partition_index") for p in (t.get("partitions") or [])),
             "replica_counts": sorted(len(p.get("replica_nodes") or [])
                                      for p in (t.get("partitions") or []))}
            for t in (described or [])]
        out["stage"] = "list_topics"
        out["topics"] = sorted(admin.list_topics())
        # The BROKER's own effective configuration. This is the read that says the cluster
        # Configuration reached the broker rather than merely being stored by the control plane.
        # Isolated so a surprise in the response shape does not cost the partition-count
        # legs, which are the subject.
        out["stage"] = "describe_broker_configs"
        try:
            dc = admin.describe_cluster()
            ids = sorted(str(b.get("node_id")) for b in dc.get("brokers") or [])
            out["broker_ids"] = ids
            out["controller_id"] = dc.get("controller_id")
            out["cluster_id"] = dc.get("cluster_id")
        except Exception as exc:
            ids = []
            out["describe_cluster_error"] = "%s: %s" % (type(exc).__name__, exc)
        wanted = list(event.get("broker_config_names") or [])
        out["broker_configs"] = {}
        for bid in ids:
            try:
                # config_filter='all' rather than the default 'modified', so a property that happens
                # to equal the Apache default is still reported instead of silently missing.
                raw = admin.describe_configs(
                    [ConfigResource(ConfigResourceType.BROKER, bid)], config_filter="all")
                entries = (raw.get("broker") or {}).get(bid) or {}
                out["broker_configs"][bid] = {
                    name: (cfg.get("value") if isinstance(cfg, dict) else cfg)
                    for name, cfg in entries.items() if not wanted or name in wanted}
            except Exception as exc:
                out["broker_configs"][bid] = {"__error__": "%s: %s" % (type(exc).__name__, exc)}
        out["ok"] = True
        out["stage"] = None
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
        out["traceback"] = traceback.format_exc()[-900:]
    finally:
        try:
            admin.close()
        except Exception:
            pass
    return out


def _produce(event, budget_s):
    """Produce records and return the metadata the BROKER assigned to each one, or the per-record
    Kafka protocol error. A per-record failure is a RETURN VALUE, never a raise: the errno is what
    the caller asserts, and an exception escaping the op would lose the protocol code."""
    from kafka import KafkaProducer
    out = {"ok": False, "stage": "connect"}
    kw = _conn(event)
    # acks='all', not the default: with acks=1 the leader appends and acks at once but the HIGH
    # WATERMARK does not advance until the replica has caught up, so an acks=1 produce followed by a
    # fetch legitimately returns an offset and ZERO readable records.
    kw["acks"] = "all"
    # A produce to a topic that does not exist blocks in metadata discovery for max_block_ms before
    # failing, so the auto-create sub-probe needs this short and stated rather than the 60 s default.
    kw["max_block_ms"] = int(event.get("max_block_ms", 30000))
    try:
        prod, out["connect_attempts"] = _retry(lambda: KafkaProducer(**kw), budget_s)
    except Exception as exc:
        out["stage"] = "connect"
        out["errors"] = [{"i": -1, "type": type(exc).__name__, "error": str(exc),
                          "kafka_error": getattr(exc, "message", None),
                          "kafka_errno": getattr(exc, "errno", None)}]
        return out
    try:
        out["stage"] = "send"
        futures = [prod.send(event["topic"], key=None, value=base64.b64decode(v))
                   for v in event["values"]]
        try:
            prod.flush(timeout=60)
        except Exception as exc:
            out["flush_error"] = "%s: %s" % (type(exc).__name__, exc)
        meta, errors = [], []
        for i, f in enumerate(futures):
            try:
                m = f.get(timeout=60)
                meta.append({"i": i, "partition": m.partition, "offset": m.offset})
            except Exception as exc:
                errors.append({"i": i, "type": type(exc).__name__, "error": str(exc),
                               "kafka_error": getattr(exc, "message", None),
                               "kafka_errno": getattr(exc, "errno", None)})
        out["metadata"] = meta
        out["errors"] = errors
        out["ok"] = not errors
        out["stage"] = None if not errors else "send"
    finally:
        try:
            prod.close(timeout=15)
        except Exception:
            pass
    return out


def _http_get(event):
    """One HTTP/1.1 GET against a broker's Prometheus exporter, over a raw socket.

    Raw rather than urllib because the exporter is a plain non-AWS-API HTTP endpoint inside the VPC
    and the interesting outcomes are (a) nothing is listening, (b) something is listening and serves
    Prometheus text-exposition format. urllib collapses the first into the same URLError as a DNS
    failure and hides the status line; here both the errno and the raw status line come back.

    The body is returned base64-encoded and TRUNCATED to `max_bytes`: an MSK JMX exporter response is
    hundreds of kilobytes, and the op's result travels as JSON. The check asserts on
    families and label substrings, both of which survive truncation — and `truncated` is reported so
    an absent family cannot be silently blamed on the cut.
    """
    host = event["host"]
    port = int(event["port"])
    path = event.get("path", "/metrics")
    max_bytes = int(event.get("max_bytes", 3 << 20))
    t0 = time.monotonic()
    out = {"ok": False, "stage": "connect", "target": "%s:%s" % (host, port), "path": path}
    try:
        sock = socket.create_connection((host, port), timeout=float(event.get("timeout_s", 10)))
    except Exception as exc:
        out["connected"] = False
        out["seconds"] = round(time.monotonic() - t0, 2)
        out["error"] = "%s: errno=%s %s" % (type(exc).__name__, getattr(exc, "errno", None), exc)
        # A refusal is a legitimate RESULT for this op, not a failure of the op.
        out["ok"] = True
        return out
    out["connected"] = True
    try:
        out["stage"] = "request"
        req = ("GET %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: sim2real-exporter-probe\r\n"
               "Accept: */*\r\nConnection: close\r\n\r\n" % (path, host, port))
        sock.sendall(req.encode())
        out["stage"] = "read"
        sock.settimeout(float(event.get("read_timeout_s", 30)))
        chunks, total = [], 0
        while total < max_bytes:
            try:
                b = sock.recv(65536)
            except socket.timeout:
                out["read_timeout"] = True
                break
            if not b:
                break
            chunks.append(b)
            total += len(b)
        raw = b"".join(chunks)
        out["truncated"] = total >= max_bytes
        head, _, body = raw.partition(b"\r\n\r\n")
        header_lines = head.decode("latin-1").split("\r\n")
        out["status_line"] = header_lines[0] if header_lines else None
        out["headers"] = header_lines[1:]
        out["body_bytes"] = len(body)
        out["body_b64"] = base64.b64encode(body).decode()
        out["seconds"] = round(time.monotonic() - t0, 2)
        out["ok"] = True
        out["stage"] = None
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
        out["traceback"] = traceback.format_exc()[-800:]
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return out


def handler(event, context):
    op = (event or {}).get("op")
    try:
        # Clamp the retry budget to the op's remaining time, so a slow broker ends in a verdict
        # within the check's own budget.
        budget = max(10.0, (context.get_remaining_time_in_millis() / 1000.0) - 25.0)
    except Exception:
        budget = float(event.get("budget_s", 120))
    try:
        if op == "tcp_ready":
            return _tcp_ready(event)
        if op == "kafka_ready":
            return _kafka_ready(event)
        if op == "api_versions":
            return _api_versions(event)
        if op == "http_get":
            return _http_get(event)
        fn = {"admin": _admin, "produce": _produce}.get(op)
        if fn is not None:
            return fn(event, budget)
        return {"ok": False, "stage": "dispatch", "error": "unknown op %r" % (op,)}
    except Exception as exc:
        return {"ok": False, "stage": "handler", "type": type(exc).__name__,
                "error": "%s: %s" % (type(exc).__name__, exc),
                "traceback": traceback.format_exc()[-1500:]}
'''


# ===== self-contained plumbing =================================================================


def _dp_fail(msg: str) -> AssertionError:
    """The native data-plane fidelity FAIL. Returned rather than raised so a call site keeps its
    `from exc` chaining."""
    return AssertionError(f"{DATAPLANE_MARKER}: {msg}")


def _code_of(exc: ClientError) -> str:
    """The error code with its modelled Exception/Fault suffix stripped. EVERY comparison against
    this must use the BASE form: `NotFoundException` arrives here as `NotFound`."""
    code = exc.response.get("Error", {}).get("Code") or ""
    for suffix in ("Exception", "Fault"):
        if code.endswith(suffix) and len(code) > len(suffix):
            return code[: -len(suffix)]
    return code


def _msg_of(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Message") or str(exc)


def _poll(probe, predicate, *, timeout_s: float, interval_s: float):
    """Poll `probe` until `predicate`. Returns the last observation, or None on timeout — returns
    rather than raises so the caller decides the verdict."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            return None
        time.sleep(interval_s)


# ---- the network -----------------------------------------------------------------------------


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


# ---- the handler's ops, run on the in-VPC runner ---------------------------------------------

_HANDLER_NS: dict = {}


class _Remaining:
    """The handler's context: how long one op may still run."""

    def __init__(self, seconds: float):
        self._end = time.monotonic() + seconds

    def get_remaining_time_in_millis(self) -> int:
        return int(max(0.0, self._end - time.monotonic()) * 1000)


def _invoke(ctx, payload: dict) -> dict:
    """Run one handler op in this process, on the in-VPC runner, and return its result.

    The event and the result round-trip through JSON.
    """
    if not _HANDLER_NS:
        exec(compile(_HANDLER_SRC, "<msk-ops>", "exec"), _HANDLER_NS)  # noqa: S102
    event = json.loads(json.dumps(payload))
    left = ctx.time_left()
    budget = _FN_TIMEOUT_S if left is None else max(1.0, min(_FN_TIMEOUT_S, left - 5.0))
    out = _HANDLER_NS["handler"](event, _Remaining(budget))
    out = json.loads(json.dumps(out))
    # Printed so a later failure can be attributed after the cluster is gone.
    summary = {k: v for k, v in out.items() if k != "records"}
    if "records" in out:
        summary["n_records"] = len(out["records"])
    print(f"[check] op={payload.get('op')!r} -> {json.dumps(summary, default=str)[:1200]}")
    return out


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


# ---- the cluster -----------------------------------------------------------------------------


def _create_provisioned_cluster(ctx, msk, net: dict) -> str:
    """A PROVISIONED MSK cluster with the JMX exporter ENABLED and the node exporter DISABLED.

    The asymmetry is the experiment: both exporters are fields on the same OpenMonitoring.Prometheus
    structure, submitted in the same CreateCluster call, and the only thing that may differ between
    the two ports below is which of the two booleans was true. A target that opens both, or neither,
    or that stores the structure and opens nothing, fails a different leg in each case.

    Provisioned rather than Serverless because OpenMonitoring does not exist on MSK Serverless.
    PLAINTEXT and unauthenticated on the Kafka listener so a handshake failure is never reported as
    an exporter finding.
    """
    subnets = sorted(net["subnet_ids"])[:_BROKERS]
    assert len(subnets) == _BROKERS, (
        f"the run network offers private subnets {net['subnet_ids']!r}; this check needs exactly "
        f"{_BROKERS} so every broker can be probed independently")
    name = ctx.unique_name("sim2real-behav-kmon-msk-")[:64]
    try:
        created = msk.create_cluster(
            ClusterName=name,
            KafkaVersion=_KAFKA_VERSION,
            NumberOfBrokerNodes=len(subnets),
            BrokerNodeGroupInfo={"InstanceType": _BROKER_TYPE, "ClientSubnets": subnets,
                                 "SecurityGroups": [net["sg_id"]]},
            OpenMonitoring={"Prometheus": {
                "JmxExporter": {"EnabledInBroker": True},
                "NodeExporter": {"EnabledInBroker": False}}},
            EncryptionInfo={"EncryptionInTransit": {"ClientBroker": "PLAINTEXT",
                                                    "InCluster": True}},
            ClientAuthentication={"Unauthenticated": {"Enabled": True}},
            Tags={t["Key"]: t["Value"] for t in _MANAGED_TAGS})
    except ClientError as exc:
        if _code_of(exc) not in _MSK_NO_CAPACITY:
            raise
        raise AssertionError(
            f"MSK cannot currently place {len(subnets)}x {_BROKER_TYPE} in {subnets!r}: "
            f"{_msg_of(exc)}") from exc
    arn = created["ClusterArn"]
    # Registered IMMEDIATELY, before the ACTIVE poll: two brokers are the only billable thing this
    # check creates and a poll that times out must not strand them.
    ctx.on_cleanup(lambda: _delete_cluster(msk, arn))
    assert created.get("State") in ("CREATING", "ACTIVE"), (
        f"create_cluster reported State={created.get('State')!r} for {name!r}, expected 'CREATING' "
        f"or 'ACTIVE'")
    return arn


def _broker_hosts(bootstrap: str) -> list[str]:
    """Every broker hostname the PLAINTEXT bootstrap string advertises. The exporters are per-broker,
    so probing only the first would let a target that runs one exporter and none on the others pass."""
    hosts = sorted({e.rpartition(":")[0] for e in bootstrap.split(",") if e.strip()})
    assert hosts, f"no broker hosts could be parsed out of {bootstrap!r}"
    return hosts


def _await_active(ctx, msk, arn: str, *, timeout_s: float, why: str) -> dict:
    """Poll to ACTIVE, RAISING on timeout. Never returns the last value: a caller that treated a
    timeout as an observation would assert against a cluster that is still changing."""
    desc = _poll(lambda: msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"],
                 lambda d: d["State"] in ("ACTIVE", "FAILED"),
                 timeout_s=timeout_s, interval_s=30)
    if desc is None:
        raise AssertionError(
            f"{arn} did not reach a terminal state within {timeout_s}s while {why}; last state was "
            f"{msk.describe_cluster_v2(ClusterArn=arn)['ClusterInfo']['State']!r}")
    assert desc["State"] == "ACTIVE", (
        f"cluster {arn} is {desc['State']!r} after {why}, expected 'ACTIVE': "
        f"{desc.get('StateInfo')!r}")
    return desc


#: How long teardown waits for a deleted cluster to be gone: its ENIs hold the security group,
#: whose delete follows, until then.
_CLUSTER_GONE_S = 1100


def _delete_cluster(msk, arn: str) -> None:
    """DeleteCluster, then poll until the cluster reads DELETING or is gone; any other answer raises.

    BadRequest (the cluster is still CREATING or UPDATING) is retried every 2 s to a deadline.
    """
    deadline = time.monotonic() + 300
    while True:
        try:
            msk.delete_cluster(ClusterArn=arn)
            break
        except ClientError as exc:
            if _code_of(exc) in ("NotFound", "ResourceNotFound"):
                return
            if _code_of(exc) != "BadRequest" or time.monotonic() >= deadline:
                raise
        time.sleep(2)

    def _state():
        try:
            return msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
        except ClientError as exc:
            if _code_of(exc) in ("NotFound", "ResourceNotFound"):
                return "GONE"
            raise

    last = _poll(_state, lambda s: s == "GONE", timeout_s=_CLUSTER_GONE_S, interval_s=15)
    if last is None:
        raise AssertionError(
            f"DeleteCluster for {arn} was accepted but the cluster was not gone "
            f"within the bounded wait; last observed state was {_state()!r}")


def _routed(ctx, bootstrap: str, port: int | None = None) -> str:
    """The bootstrap string with each broker routed through ctx.endpoint_host (SimParity
    CONTRACT.md), at ``port`` when given; the in-VPC probe connects only to what this returns."""
    pairs = (b.rpartition(":")[::2] for b in bootstrap.split(","))
    return ",".join("%s:%d" % ctx.endpoint_host(h, port or int(p)) for h, p in pairs)


def _bootstrap(msk, arn: str) -> str:
    """The PLAINTEXT bootstrap string, polled: GetBootstrapBrokers can answer before the endpoint is
    published even on a cluster that already reports ACTIVE."""
    resp = _poll(lambda: msk.get_bootstrap_brokers(ClusterArn=arn),
                 lambda r: bool(r.get("BootstrapBrokerString")),
                 timeout_s=300, interval_s=15)
    if resp is None:
        offered = sorted(k for k in msk.get_bootstrap_brokers(ClusterArn=arn)
                         if k.startswith("Bootstrap"))
        raise _dp_fail(
            f"{arn} is ACTIVE but never published a BootstrapBrokerString; the keys it offered "
            f"were {offered!r}. Without an address there is no data plane and the Configuration "
            f"cannot be observed taking effect")
    return resp["BootstrapBrokerString"]


def _await_data_plane(ctx, bootstrap: str) -> dict:
    """Poll until the bootstrap endpoint accepts TCP and then serves the Kafka admin protocol.

    An MSK endpoint accepts connections minutes after the cluster reports ACTIVE; the poll runs on
    this check's deadline, and an endpoint that never accepts fails the check."""
    deadline = time.monotonic() + 900
    t0 = time.monotonic()
    tcp = {}
    while time.monotonic() < deadline:
        tcp = _invoke(ctx, {"op": "tcp_ready", "bootstrap": bootstrap, "timeout_s": 10})
        if tcp.get("connected"):
            print(f"[check] endpoint accepted TCP at t+{time.monotonic() - t0:.0f}s after ACTIVE: "
                  f"{tcp.get('target')!r} peer={tcp.get('peer')!r}")
            break
        time.sleep(2)
    else:
        raise _dp_fail(
            f"{bootstrap} was advertised by an ACTIVE cluster but never accepted a TCP connection "
            f"in {time.monotonic() - t0:.0f}s from the in-VPC runner, which the cluster's security "
            f"group admits on tcp/{_KAFKA_PORT}. Last: {tcp!r}")
    last = {}
    while time.monotonic() < deadline:
        last = _invoke(ctx, {"op": "kafka_ready", "bootstrap": bootstrap,
                                      "security_protocol": "PLAINTEXT"})
        if last.get("serving"):
            print(f"[check] broker served the Kafka admin protocol at "
                  f"t+{time.monotonic() - t0:.0f}s after ACTIVE")
            return dict(tcp, **{"kafka_ready": last})
        time.sleep(2)
    raise _dp_fail(
        f"{bootstrap} accepted TCP but never served a Kafka metadata request within "
        f"{time.monotonic() - t0:.0f}s of the cluster reporting ACTIVE, from inside its own VPC. A "
        f"socket that accepts and a broker that answers are different things and this is the "
        f"second. Last attempt: {last!r}")


def _bring_up(ctx):
    """Create the cluster in the run's private network and wait until its brokers serve Kafka."""
    ec2 = ctx.client("ec2")
    msk = ctx.client("kafka")
    net = _network(ctx, ec2, ports=_PROBE_PORTS)

    cluster_arn = _create_provisioned_cluster(ctx, msk, net)
    # MSK provisioning is genuinely slow; the same budget holds on every target, and a target
    # that provisions sooner ends the poll sooner.
    desc = _await_active(ctx, msk, cluster_arn, timeout_s=2700, why="reaching ACTIVE after create")
    # The control plane's own claim about the two exporter booleans, so a later port disagreement is
    # unambiguously the BROKER's and not a cluster that silently dropped the OpenMonitoring struct.
    prom = (((desc.get("Provisioned") or {}).get("OpenMonitoring") or {}).get("Prometheus") or {})
    assert (prom.get("JmxExporter") or {}).get("EnabledInBroker") is True, (
        f"DescribeClusterV2 reports OpenMonitoring.Prometheus={prom!r}; JmxExporter.EnabledInBroker "
        f"must be True, which is what CreateCluster asked for")
    assert (prom.get("NodeExporter") or {}).get("EnabledInBroker") is False, (
        f"DescribeClusterV2 reports OpenMonitoring.Prometheus={prom!r}; NodeExporter.EnabledInBroker "
        f"must be False, which is what CreateCluster asked for — the refusal leg below is only "
        f"meaningful if the control plane agrees the node exporter was never asked for")

    bootstrap = _bootstrap(msk, cluster_arn)
    for endpoint in bootstrap.split(","):
        host, _, port = endpoint.rpartition(":")
        assert int(port) > 0, (
            f"every PLAINTEXT bootstrap endpoint must carry a port, got {port!r} "
            f"(from {bootstrap!r})")
        assert re.fullmatch(r"[A-Za-z0-9.-]+", host), (
            f"bootstrap host {host!r} is not an MSK provisioned broker name for {ctx.region} "
            f"(from {bootstrap!r})")
    _await_data_plane(ctx, _routed(ctx, bootstrap))
    # What answered speaks Apache Kafka, not merely TCP: ApiVersions returns error_code 0 and
    # advertises the api keys a real broker does. Hand-framed, so no client library is between the
    # broker's bytes and this assertion.
    probe = _invoke(ctx, {"op": "api_versions", "bootstrap": _routed(ctx, bootstrap),
                                   "api_versions_api_key": _API_VERSIONS_API_KEY,
                                   "timeout_s": 20})
    if not probe.get("ok"):
        raise _dp_fail(
            f"the PLAINTEXT listener {probe.get('target')!r} accepted TCP but did not answer a "
            f"hand-framed ApiVersions request (stage {probe.get('stage')!r}): "
            f"{probe.get('error')!r}")
    assert probe.get("error_code") == 0, (
        f"ApiVersions on {probe.get('target')!r} returned error_code {probe.get('error_code')!r}, "
        f"expected 0")
    # CreateTopics (19), Metadata (3), DescribeConfigs (32) and Produce (0) are the api keys the
    # rest of this check depends on. Asserting their PRESENCE (not a version range) keeps this a
    # capability check rather than a pinned protocol version.
    for key in (0, 3, 19, 32):
        assert key in (probe.get("api_keys") or []), (
            f"the broker's ApiVersions response advertises {probe.get('n_api_keys')!r} api keys "
            f"and does not include key {key}, which the rest of this check needs: "
            f"{probe.get('api_keys')!r}")
    return msk, cluster_arn, bootstrap


def _parse_prometheus(body: bytes) -> dict:
    """Split a Prometheus text-exposition body into the pieces this check asserts on.

    Not a full parser and not meant to be: it returns the metric-family names declared by `# TYPE`
    lines, the sample lines, and nothing interpreted. Interpreting values here would put a parser of
    ours between the exporter's bytes and the verdict.
    """
    text = body.decode("utf-8", "replace")
    families, samples, helps = set(), [], 0
    for line in text.splitlines():
        if line.startswith("# TYPE "):
            parts = line.split()
            if len(parts) >= 3:
                families.add(parts[2])
        elif line.startswith("# HELP "):
            helps += 1
        elif line and not line.startswith("#"):
            samples.append(line)
    return {"families": families, "samples": samples, "n_help": helps}


def _fetch_exporter(ctx, host: str, port: int) -> dict:
    to_host, to_port = ctx.endpoint_host(host, port)
    resp = _invoke(ctx, {"op": "http_get", "host": to_host, "port": to_port,
                                  "path": _EXPORTER_PATH, "timeout_s": 10,
                                  "read_timeout_s": 30})
    if not resp.get("ok"):
        raise _dp_fail(
            f"the exporter probe against {host}:{port}{_EXPORTER_PATH} could not complete "
            f"(stage {resp.get('stage')!r}): {resp.get('error')!r}")
    return resp


@tags("axis:happy-path", "cap:c1", "concern:metrics", "concern:negative-classes", "dp:endpoint", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """On every broker of a cluster with only the JMX exporter enabled, the exporter serves Prometheus text naming
    a topic this run created while the node exporter port refuses the same probe, and after UpdateMonitoring
    enables the node exporter the same probe returns its metrics."""
    _msk, cluster_arn, bootstrap = _bring_up(ctx)
    msk = ctx.client("kafka")
    hosts = _broker_hosts(bootstrap)
    assert len(hosts) == _BROKERS, (
        f"the bootstrap string {bootstrap!r} names {len(hosts)!r} distinct broker hosts; a "
        f"{_BROKERS}-broker cluster must advertise {_BROKERS} so every exporter is probed")

    # ---- 3 (set up the observable): a topic with a name nothing recorded can carry ------------
    topic = ctx.unique_name("sim2real-behav-kmon-topic-")
    base = {"bootstrap": _routed(ctx, bootstrap), "security_protocol": "PLAINTEXT"}
    made = _invoke(ctx, dict(base, op="admin", topic=topic,
                                      partitions=_TOPIC_PARTITIONS,
                                      replication=_BROKERS))
    if not made.get("ok"):
        raise _dp_fail(
            f"could not create the observed topic {topic!r} on {bootstrap!r} "
            f"(stage {made.get('stage')!r}): {made.get('error')!r}")
    made_desc = made.get("described") or []
    assert len(made_desc) == 1 and made_desc[0].get("n_partitions") == _TOPIC_PARTITIONS, (
        f"the broker's describe_topics for {topic!r} returned {made_desc!r}; expected one entry "
        f"with {_TOPIC_PARTITIONS} partitions before the exporter is asked about it")
    produced = _invoke(ctx, dict(base, op="produce", topic=topic,
                                          values=[_b64(b"sim2real-kmon-%d-\x00\xff" % i)
                                                  for i in range(_RECORDS)]))
    if not produced.get("ok"):
        raise _dp_fail(
            f"producing {_RECORDS} records to {topic!r} failed: errors={produced.get('errors')!r} "
            f"flush={produced.get('flush_error')!r}; without records the per-partition exporter "
            f"series this check reads may legitimately be absent")

    # ---- 1. the JMX exporter serves Prometheus text, on EVERY broker --------------------------
    topic_label = f'topic="{topic}"'
    partitions_seen: set[str] = set()
    for host in hosts:
        resp = _fetch_exporter(ctx, host, _JMX_EXPORTER_PORT)
        assert resp.get("connected"), (
            f"the JMX exporter port {_JMX_EXPORTER_PORT} on broker {host} did not accept a "
            f"connection from inside the cluster's VPC, although DescribeClusterV2 reports "
            f"JmxExporter.EnabledInBroker=True: {resp.get('error')!r}")
        status = resp.get("status_line") or ""
        assert status.startswith("HTTP/1.") and " 200 " in status, (
            f"the JMX exporter on {host}:{_JMX_EXPORTER_PORT}{_EXPORTER_PATH} answered "
            f"{status!r}, not an HTTP 200. Headers: {resp.get('headers')!r}")
        parsed = _parse_prometheus(base64.b64decode(resp["body_b64"]))
        assert parsed["n_help"] > 0 and parsed["families"], (
            f"the body from {host}:{_JMX_EXPORTER_PORT} is {resp.get('body_bytes')!r} bytes with "
            f"{parsed['n_help']!r} '# HELP' lines and {len(parsed['families'])!r} declared families, "
            f"so it is not Prometheus text-exposition format (truncated={resp.get('truncated')!r})")
        kafka_families = sorted(f for f in parsed["families"] if f.startswith("kafka"))
        assert kafka_families, (
            f"the exporter on {host}:{_JMX_EXPORTER_PORT} declared {len(parsed['families'])!r} "
            f"metric families and NOT ONE begins with 'kafka': "
            f"{sorted(parsed['families'])[:15]!r}")
        # 3. the body is about THIS cluster's state, not a fixture.
        matched = [ln for ln in parsed["samples"] if topic_label in ln]
        for ln in matched:
            start = ln.find('partition="')
            if start >= 0:
                rest = ln[start + len('partition="'):]
                partitions_seen.add(rest[:rest.find('"')])
        print(f"[check] {host}:{_JMX_EXPORTER_PORT} served {resp.get('body_bytes')!r} bytes, "
              f"{len(parsed['families'])!r} families ({len(kafka_families)!r} kafka*), "
              f"{len(matched)!r} lines labelled {topic_label}")
    assert partitions_seen, (
        f"no sample line on any broker's JMX exporter carried the label {topic_label}, for a topic "
        f"this run created with {_TOPIC_PARTITIONS} partitions and produced {_RECORDS} records to. "
        f"An exporter serving a fixed body cannot know this name, so its absence means the endpoint "
        f"is not reporting real broker state")
    assert partitions_seen == {str(i) for i in range(_TOPIC_PARTITIONS)}, (
        f"the exporter reported partition labels {sorted(partitions_seen)!r} for {topic!r}; the "
        f"topic was created with {_TOPIC_PARTITIONS} partitions, so 0..{_TOPIC_PARTITIONS - 1} were "
        f"expected")

    # ---- 2. the twin: the DISABLED node exporter refuses, on the same hosts -------------------
    for host in hosts:
        for attempt in (1, 2):
            resp = _fetch_exporter(ctx, host, _NODE_EXPORTER_PORT)
            assert not resp.get("connected"), (
                f"the node exporter port {_NODE_EXPORTER_PORT} on broker {host} ACCEPTED a "
                f"connection on attempt {attempt} and answered {resp.get('status_line')!r}, "
                f"although CreateCluster asked for NodeExporter.EnabledInBroker=False and "
                f"DescribeClusterV2 confirms it. The JMX exporter on {_JMX_EXPORTER_PORT} accepted "
                f"on the same host, so this is a target that opens every port rather than the two "
                f"it was configured for")
        print(f"[check] {host}:{_NODE_EXPORTER_PORT} refused twice while the node exporter is off")

    # ---- 4. restore: enable the node exporter and demand the SAME probe succeed ---------------
    current = msk.describe_cluster_v2(ClusterArn=cluster_arn)["ClusterInfo"]
    version = (current.get("Provisioned") or {}).get("CurrentVersion") or current.get(
        "CurrentVersion")
    assert version, (
        f"DescribeClusterV2 for {cluster_arn} reports no CurrentVersion, so UpdateMonitoring cannot "
        f"be called: {current!r}")
    op_arn = msk.update_monitoring(
        ClusterArn=cluster_arn, CurrentVersion=version,
        OpenMonitoring={"Prometheus": {"JmxExporter": {"EnabledInBroker": True},
                                       "NodeExporter": {"EnabledInBroker": True}}},
    )["ClusterOperationArn"]
    # Bounded and RAISING. MSK applies this as a rolling cluster operation whose duration is not
    # documented; the poll waits on the operation's own terminal state, not on a sleep.
    op = _poll(lambda: msk.describe_cluster_operation_v2(
        ClusterOperationArn=op_arn)["ClusterOperationInfo"],
        lambda o: (o.get("OperationState") or "").upper() in (
            "UPDATE_COMPLETE", "UPDATE_FAILED", "PENDING_UPDATE_ROLLBACK", "UPDATE_IN_PROGRESS_ROLLBACK"),
        timeout_s=1800, interval_s=30)
    if op is None:
        raise AssertionError(
            f"the UpdateMonitoring operation {op_arn} never reached a terminal state within the "
            f"bounded wait; last state was "
            f"{msk.describe_cluster_operation_v2(ClusterOperationArn=op_arn)['ClusterOperationInfo'].get('OperationState')!r}")
    assert (op.get("OperationState") or "").upper() == "UPDATE_COMPLETE", (
        f"the UpdateMonitoring operation {op_arn} ended in OperationState "
        f"{op.get('OperationState')!r}, expected 'UPDATE_COMPLETE': {op.get('ErrorInfo')!r}")
    _await_active(ctx, msk, cluster_arn, timeout_s=900,
                  why="returning to ACTIVE after UpdateMonitoring")
    after = msk.describe_cluster_v2(ClusterArn=cluster_arn)["ClusterInfo"]
    after_prom = (((after.get("Provisioned") or {}).get("OpenMonitoring") or {})
                  .get("Prometheus") or {})
    assert (after_prom.get("NodeExporter") or {}).get("EnabledInBroker") is True, (
        f"after UpdateMonitoring the control plane still reports "
        f"OpenMonitoring.Prometheus={after_prom!r}; NodeExporter.EnabledInBroker must now be True")
    for host in hosts:
        resp = _fetch_exporter(ctx, host, _NODE_EXPORTER_PORT)
        assert resp.get("connected"), (
            f"after UpdateMonitoring enabled the node exporter and the cluster returned to ACTIVE, "
            f"the IDENTICAL probe of {host}:{_NODE_EXPORTER_PORT} was still refused: "
            f"{resp.get('error')!r}. Without this beat the refusal above is indistinguishable from "
            f"a port MSK never opens")
        status = resp.get("status_line") or ""
        assert status.startswith("HTTP/1.") and " 200 " in status, (
            f"the node exporter on {host}:{_NODE_EXPORTER_PORT}{_EXPORTER_PATH} answered "
            f"{status!r}, not an HTTP 200, after being enabled")
        parsed = _parse_prometheus(base64.b64decode(resp["body_b64"]))
        node_families = sorted(f for f in parsed["families"] if f.startswith("node"))
        assert node_families, (
            f"the newly enabled node exporter on {host}:{_NODE_EXPORTER_PORT} declared "
            f"{len(parsed['families'])!r} metric families and NOT ONE begins with 'node': "
            f"{sorted(parsed['families'])[:15]!r}. A port that opens and serves the JMX body is not "
            f"a node exporter")
        print(f"[check] {host}:{_NODE_EXPORTER_PORT} now serves {len(node_families)!r} node* "
              f"families after UpdateMonitoring")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
