"""msk-cluster-configuration-num-partitions-default-is-applied-by-the-broker."""
from __future__ import annotations

import base64
import json
import re
import random
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "msk-cluster-configuration-num-partitions-default-is-applied-by-the-broker"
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

# The replication factor the Configuration declares. Fixed at the broker count rather than
# randomised: it is the strongest value the cluster can satisfy, and a -1 CreateTopics that comes
# back with fewer replicas than the Configuration asked for is then unambiguous.
_CONFIG_REPLICATION = _BROKERS

# Kafka protocol constant, not an account-varying limit: UNKNOWN_TOPIC_OR_PARTITION.
_UNKNOWN_TOPIC_OR_PARTITION = 3

# MSK rejects a create it cannot place. Distinguished from a fidelity failure because "this region
# has no t3.small capacity right now" is not a statement about any target.
_MSK_NO_CAPACITY = frozenset({"TooManyRequests", "ServiceUnavailable", "InternalServerError"})

_FN_TIMEOUT_S = 300

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real", "Value": "kafka-dataplane"},
]


# A native data-plane FAIL marker, classified as a real fidelity failure ahead of the generic
# connection-error patterns. Load-bearing because the failure messages below interpolate errno
# text, and `Connection refused` / `timed out` would otherwise match those generic patterns first.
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
        # kafka-python 3.x returns the MetadataResponse field names (partition_index,
        # replica_nodes); 2.x returned partition and replicas.
        out["described"] = [
            {"name": t.get("name"), "error_code": t.get("error_code"),
             "n_partitions": len(t.get("partitions") or []),
             "partition_ids": sorted(p.get("partition_index", p.get("partition"))
                                     for p in (t.get("partitions") or [])),
             "replica_counts": sorted(len(p.get("replica_nodes", p.get("replicas")) or [])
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
            ids = sorted(str(b.get("broker_id", b.get("node_id"))) for b in dc.get("brokers") or [])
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
        try:
            futures = [prod.send(event["topic"], key=None, value=base64.b64decode(v))
                       for v in event["values"]]
        except Exception as exc:
            # kafka-python 3.x never surfaces the broker's refusal for a topic it cannot find: send()
            # retries metadata until max_block_ms and raises a client-side KafkaTimeoutError. The
            # broker's own answer is the topic's error code in a MetadataResponse, so it is read
            # back directly and reported as this record's errno.
            out["errors"] = [{"i": -1, "type": type(exc).__name__, "error": str(exc),
                              "kafka_error": getattr(exc, "message", None),
                              "kafka_errno": _metadata_errno(event)}]
            return out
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


def _metadata_errno(event):
    """The error code a MetadataResponse carries for event["topic"], or None if unreadable."""
    from kafka.admin import KafkaAdminClient
    try:
        admin = KafkaAdminClient(**_conn(event))
    except Exception:
        return None
    try:
        for t in admin.describe_topics(topics=[event["topic"]]) or []:
            if t.get("name") == event["topic"]:
                return t.get("error_code")
        return None
    except Exception:
        return None
    finally:
        admin.close()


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
        fn = {"admin": _admin, "produce": _produce}.get(op)
        if fn is not None:
            return fn(event, budget)
        return {"ok": False, "stage": "dispatch", "error": "unknown op %r" % (op,)}
    except Exception as exc:
        return {"ok": False, "stage": "handler", "type": type(exc).__name__,
                "error": "%s: %s" % (type(exc).__name__, exc),
                "traceback": traceback.format_exc()[-1500:]}
'''


# ===== shared helpers ===========================================================================


def _dp_fail(msg: str) -> AssertionError:
    """The native data-plane fidelity failure. Returned rather than raised so a call site keeps
    its `from exc` chaining."""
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


def _configuration(ctx, msk, partitions: int) -> tuple[str, int]:
    """An MSK cluster Configuration whose server.properties declares a RANDOMISED num.partitions.

    Randomised, not a literal: the number is minted from the live
    process, so no recorded transcript can carry the value the broker must report back. A target that
    replays a golden CreateConfiguration response, or that stores the properties and serves an
    Apache default to clients, cannot produce it.

    `auto.create.topics.enable=false` is declared alongside so the negative sub-probe below has a
    stated reason, and `default.replication.factor` so the -1 CreateTopics has a second field to be
    graded on. Registered for cleanup immediately; DeleteConfiguration is refused while a cluster
    references it, so _delete_configuration retries through that conflict.
    """
    props = (f"auto.create.topics.enable=false\n"
             f"default.replication.factor={_CONFIG_REPLICATION}\n"
             f"num.partitions={partitions}\n")
    name = ctx.unique_name("sim2real-behav-kcfg-")
    created = msk.create_configuration(
        Name=name,
        Description="sim2real: does a cluster Configuration reach the brokers?",
        KafkaVersions=[_KAFKA_VERSION],
        ServerProperties=props.encode())
    arn = created["Arn"]
    revision = created["LatestRevision"]["Revision"]
    ctx.on_cleanup(lambda: _delete_configuration(msk, arn))
    return arn, revision


def _delete_configuration(msk, arn: str) -> None:
    """DeleteConfiguration, retried through the in-use conflict the cluster delete leaves behind.

    A Configuration costs nothing to keep, but it counts against a per-account limit, so a delete
    that is still refused once the retry budget runs out raises rather than passing as clean.
    """
    deadline = time.monotonic() + 300
    while True:
        try:
            msk.delete_configuration(Arn=arn)
            return
        except ClientError as exc:
            code = _code_of(exc)
            if code in ("NotFound", "ResourceNotFound"):
                return
            if code not in ("BadRequest", "Conflict") or time.monotonic() >= deadline:
                raise
            time.sleep(2)


def _create_provisioned_cluster(ctx, msk, net: dict, config_arn: str, revision: int) -> str:
    """A PROVISIONED MSK cluster carrying the Configuration, with its delete registered first.

    Provisioned rather than Serverless, and that is a constraint rather than a preference: MSK
    Serverless does not support cluster Configurations at all, so the ~150 s Serverless path
    cannot exercise this subject. The cost is 20-40 minutes to ACTIVE.

    PLAINTEXT and unauthenticated on purpose (see _KAFKA_PORT). One broker per subnet because MSK
    rejects a NumberOfBrokerNodes that is not a multiple of the client-subnet count.
    """
    subnets = sorted(net["subnet_ids"])[:_BROKERS]
    assert len(subnets) == _BROKERS, (
        f"the run network offers private subnets {net['subnet_ids']!r}; this check needs exactly "
        f"{_BROKERS} so that default.replication.factor={_CONFIG_REPLICATION} is satisfiable")
    name = ctx.unique_name("sim2real-behav-kcfg-msk-")[:64]
    try:
        created = msk.create_cluster(
            ClusterName=name,
            KafkaVersion=_KAFKA_VERSION,
            NumberOfBrokerNodes=len(subnets),
            BrokerNodeGroupInfo={"InstanceType": _BROKER_TYPE, "ClientSubnets": subnets,
                                 "SecurityGroups": [net["sg_id"]]},
            ConfigurationInfo={"Arn": config_arn, "Revision": revision},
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


#: How long teardown waits for a deleted cluster to be gone: its ENIs hold the security group,
#: whose delete follows, until then.
_CLUSTER_GONE_S = 1100


def _delete_cluster(msk, arn: str) -> None:
    """DeleteCluster, then POLL that the deletion actually progressed — the most expensive resource
    in this suite, so a delete that is refused or never progresses raises rather than passing as
    clean."""
    try:
        msk.delete_cluster(ClusterArn=arn)
    except ClientError as exc:
        if _code_of(exc) not in ("NotFound", "ResourceNotFound"):
            raise
        return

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
            f"DeleteCluster for {arn} was accepted but the cluster was not gone within "
            f"{_CLUSTER_GONE_S}s; still {_state()!r}")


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
    ec2, msk = ctx.client("ec2"), ctx.client("kafka")
    net = _network(ctx, ec2)

    # The randomised subject value, minted here so nothing recorded can carry it.
    partitions = random.randrange(2, 7)
    config_arn, revision = _configuration(ctx, msk, partitions)
    # An independent read of the Configuration revision, through DescribeConfigurationRevision
    # rather than the CreateConfiguration response, before it is ever attached to a cluster. This is
    # the control-plane half; the broker half is the whole point of the check.
    stored = msk.describe_configuration_revision(Arn=config_arn, Revision=revision)
    stored_props = (stored.get("ServerProperties") or b"").decode("utf-8", "replace")
    assert f"num.partitions={partitions}" in stored_props, (
        f"DescribeConfigurationRevision for {config_arn} rev={revision} returned server properties "
        f"{stored_props!r}, which do not contain num.partitions={partitions}")

    cluster_arn = _create_provisioned_cluster(ctx, msk, net, config_arn, revision)
    # MSK provisioning is genuinely slow; the same budget holds on every target, and a target
    # that provisions sooner ends the poll sooner.
    desc = _poll(lambda: msk.describe_cluster_v2(ClusterArn=cluster_arn)["ClusterInfo"],
                 lambda d: d["State"] in ("ACTIVE", "FAILED"),
                 timeout_s=2700, interval_s=30)
    if desc is None:
        raise AssertionError(
            f"{cluster_arn} never left CREATING within the bounded wait; last state was "
            f"{msk.describe_cluster_v2(ClusterArn=cluster_arn)['ClusterInfo']['State']!r}")
    assert desc["State"] == "ACTIVE", (
        f"cluster {cluster_arn} is {desc['State']!r}, expected 'ACTIVE': {desc.get('StateInfo')!r}")
    # The control plane's own claim about which Configuration revision this cluster carries. Asserted
    # so a later broker disagreement is unambiguously the BROKER's, not a cluster that silently
    # dropped the ConfigurationInfo at create time.
    carried = (desc.get("Provisioned") or {}).get("CurrentBrokerSoftwareInfo") or {}
    assert carried.get("ConfigurationArn") == config_arn, (
        f"DescribeClusterV2 reports the cluster carries ConfigurationArn "
        f"{carried.get('ConfigurationArn')!r}, not the {config_arn!r} passed to CreateCluster")
    assert int(carried.get("ConfigurationRevision") or -1) == revision, (
        f"DescribeClusterV2 reports ConfigurationRevision "
        f"{carried.get('ConfigurationRevision')!r}, not the {revision!r} passed to CreateCluster")

    bootstrap = _bootstrap(msk, cluster_arn)
    for endpoint in bootstrap.split(","):
        host, _, port = endpoint.rpartition(":")
        assert int(port) > 0, (
            f"every PLAINTEXT bootstrap endpoint must carry a port, got {port!r} "
            f"(from {bootstrap!r})")
        assert re.fullmatch(r"[A-Za-z0-9.-]+", host), (
            f"bootstrap host {host!r} is not an MSK provisioned broker name for {ctx.region} "
            f"(from {bootstrap!r})")
    bootstrap = _routed(ctx, bootstrap)
    _await_data_plane(ctx, bootstrap)
    # What answered speaks Apache Kafka, not merely TCP: ApiVersions returns error_code 0 and
    # advertises the api keys a real broker does. Hand-framed, so no client library is between the
    # broker's bytes and this assertion.
    probe = _invoke(ctx, {"op": "api_versions", "bootstrap": bootstrap,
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
    return msk, cluster_arn, bootstrap, partitions


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private",
      "plane:data")
def run(ctx) -> None:
    """A cluster Configuration's `num.partitions` and `default.replication.factor` are what the
    BROKER substitutes for a CreateTopics that asks for the default, confirmed against the brokers'
    own describe_configs and against an explicit-count control topic in the same run."""
    _msk, _arn, bootstrap, partitions = _bring_up(ctx)
    default_topic = ctx.unique_name("sim2real-behav-kcfg-default-")
    explicit_topic = ctx.unique_name("sim2real-behav-kcfg-explicit-")
    ghost_topic = ctx.unique_name("sim2real-behav-kcfg-ghost-")
    base = {"bootstrap": bootstrap, "security_protocol": "PLAINTEXT",
            "broker_config_names": ["num.partitions", "default.replication.factor",
                                    "auto.create.topics.enable"]}

    # ---- 3 (and 2): the topic that asks for the broker default -------------------------------
    got = _invoke(ctx, dict(base, op="admin", topic=default_topic,
                                     partitions=-1, replication=-1))
    if not got.get("ok"):
        raise _dp_fail(
            f"CreateTopics for {default_topic!r} with num_partitions=-1 and replication_factor=-1 "
            f"failed on {bootstrap!r} (stage {got.get('stage')!r}): {got.get('error')!r}; connect "
            f"attempts {got.get('connect_attempts')!r}. If the failure is client-side parameter "
            f"validation rather than a broker response, the repair is to frame the request "
            f"by hand, not to pass an explicit count")
    described = got.get("described") or []
    assert len(described) == 1, (
        f"the broker's describe_topics for {default_topic!r} returned {described!r}; expected "
        f"exactly one entry")
    entry = described[0]
    assert entry.get("error_code") == 0, (
        f"describe_topics for {default_topic!r} reported error_code {entry.get('error_code')!r}, "
        f"expected 0")
    # THE assertion. The expected value was minted by this process; no recording can carry it.
    assert entry.get("n_partitions") == partitions, (
        f"a topic created with num_partitions=-1 on a cluster whose Configuration declares "
        f"num.partitions={partitions} has {entry.get('n_partitions')!r} partitions "
        f"(ids {entry.get('partition_ids')!r}). The broker did not apply the cluster Configuration")
    assert entry.get("partition_ids") == list(range(partitions)), (
        f"the broker reports partition ids {entry.get('partition_ids')!r} for {default_topic!r}; "
        f"expected the contiguous range 0..{partitions - 1}")
    assert entry.get("replica_counts") == [_CONFIG_REPLICATION] * partitions, (
        f"the broker reports per-partition replica counts {entry.get('replica_counts')!r} for a "
        f"topic created with replication_factor=-1 on a cluster whose Configuration declares "
        f"default.replication.factor={_CONFIG_REPLICATION}; expected "
        f"{[_CONFIG_REPLICATION] * partitions!r}")

    # ---- 2: the brokers' own effective configuration -----------------------------------------
    broker_configs = got.get("broker_configs") or {}
    assert broker_configs, (
        f"describe_configs returned no BROKER resources at all for {bootstrap!r} "
        f"(describe_cluster said broker_ids={got.get('broker_ids')!r}, error "
        f"{got.get('describe_cluster_error')!r}); the brokers' own view of the Configuration is "
        f"what proves the file reached them")
    for bid, cfg in sorted(broker_configs.items()):
        assert "__error__" not in cfg, (
            f"describe_configs for broker {bid!r} failed: {cfg['__error__']!r}")
        assert cfg.get("num.partitions") == str(partitions), (
            f"broker {bid!r} reports num.partitions={cfg.get('num.partitions')!r}; the cluster "
            f"Configuration declares {partitions}. Full reported subset: {cfg!r}")
        assert cfg.get("default.replication.factor") == str(_CONFIG_REPLICATION), (
            f"broker {bid!r} reports default.replication.factor="
            f"{cfg.get('default.replication.factor')!r}; the cluster Configuration declares "
            f"{_CONFIG_REPLICATION}")
    print(f"[check] every broker reports num.partitions={partitions} and the -1 topic got "
          f"{entry['n_partitions']} partitions with replicas {entry['replica_counts']!r}")

    # ---- 4: the control — an EXPLICIT count must win over the default ------------------------
    control = _invoke(ctx, dict(base, op="admin", topic=explicit_topic,
                                         partitions=1, replication=_CONFIG_REPLICATION))
    if not control.get("ok"):
        raise _dp_fail(
            f"the control CreateTopics for {explicit_topic!r} with an EXPLICIT num_partitions=1 "
            f"failed (stage {control.get('stage')!r}): {control.get('error')!r}")
    c_described = control.get("described") or []
    assert len(c_described) == 1 and c_described[0].get("error_code") == 0, (
        f"describe_topics for the control topic {explicit_topic!r} returned {c_described!r}; "
        f"expected exactly one entry with error_code 0")
    assert c_described[0].get("n_partitions") == 1, (
        f"a topic created with an EXPLICIT num_partitions=1 has "
        f"{c_described[0].get('n_partitions')!r} partitions. The broker is applying its "
        f"num.partitions default ({partitions}) to a request that specified a count, so the "
        f"{partitions} observed above says nothing about the Configuration")
    # And the two topics must differ, which is the whole contrast in one line.
    assert c_described[0].get("n_partitions") != entry.get("n_partitions"), (
        f"the default-count topic and the explicit-count topic both have "
        f"{entry.get('n_partitions')!r} partitions, so nothing here distinguishes a broker that "
        f"reads its Configuration from one that returns a fixed number "
        f"(Configuration declared num.partitions={partitions}, the control asked for 1)")

    # ---- 5: sub-probe — auto.create.topics.enable=false --------------------------------------
    # The positive control first, on the same wiring: the topic that DOES exist accepts a record.
    accepted = _invoke(ctx, dict(base, op="produce", topic=default_topic,
                                          values=[_b64(b"sim2real-cfg-\x00\xff-payload")]))
    if not accepted.get("ok"):
        raise _dp_fail(
            f"the positive control for the auto-create sub-probe failed: producing to the existing "
            f"topic {default_topic!r} did not succeed: errors={accepted.get('errors')!r} "
            f"flush={accepted.get('flush_error')!r}")
    ghost = _invoke(ctx, dict(base, op="produce", topic=ghost_topic,
                                       values=[_b64(b"sim2real-cfg-ghost")]))
    assert not ghost.get("ok"), (
        f"producing to {ghost_topic!r} — a topic that was never created, on a cluster whose "
        f"Configuration declares auto.create.topics.enable=false — SUCCEEDED: "
        f"metadata={ghost.get('metadata')!r}")
    errnos = sorted({e.get("kafka_errno") for e in (ghost.get("errors") or [])})
    assert errnos == [_UNKNOWN_TOPIC_OR_PARTITION], (
        f"the refused produce to the never-created topic {ghost_topic!r} reported Kafka errnos "
        f"{errnos!r}, expected [{_UNKNOWN_TOPIC_OR_PARTITION}] (UNKNOWN_TOPIC_OR_PARTITION). "
        f"Errors: {ghost.get('errors')!r}")
    # Effect absent via an independent read: the ghost topic must not exist on the broker.
    after = _invoke(ctx, dict(base, op="admin", topic=default_topic,
                                       partitions=-1, replication=-1))
    if not after.get("ok"):
        raise _dp_fail(
            f"the effect-absent read failed (stage {after.get('stage')!r}): {after.get('error')!r}")
    assert ghost_topic not in (after.get("topics") or []), (
        f"{ghost_topic!r} exists on the broker after a produce that was refused with "
        f"UNKNOWN_TOPIC_OR_PARTITION; the broker lists "
        f"{sorted(after.get('topics') or [])[:10]!r}")
    print(f"[check] auto.create.topics.enable=false held: produce to {ghost_topic!r} refused with "
          f"errno {errnos!r} and the topic does not exist")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
