"""kafka-four-concurrent-producers-all-land-every-record-with-distinct-offsets."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kafka-four-concurrent-producers-all-land-every-record-with-distinct-offsets"
GROUP = 'concurrency'
SERVICES = ['kafka']

# MSK Serverless speaks SASL/IAM over TLS on 9098 and offers no other listener at all, which is
# why this is the only port the cluster's security group admits.
_IAM_PORT = 9098

# The longest one handler op may run; the handler's retry budget is shorter (see handler()).
_FN_TIMEOUT_S = 300

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real", "Value": "kafka-dataplane"},
]


# Marks a data-plane failure, so errno text like "Connection refused" in the message is not
# mistaken for an environment error.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


# Real MSK brokers resolve only to addresses inside the cluster's VPC, so the ops run on the
# in-VPC runner with kafka-python.

_HANDLER_SRC = r'''"""The MSK data-plane ops, run in this process on the in-VPC runner.

They make no assertions and never raise: every failure is a return value asserted on in the check.
"""
import base64, socket, ssl, time, traceback


def _tls_context():
    """TLS without verifying the broker's identity (SimParity CONTRACT.md, Artifact TLS)."""
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


def _tcp_ready(event):
    """ONE short TCP connect to the bootstrap endpoint. The readiness barrier's probe.

    Deliberately a single attempt with no internal retry: the caller polls it, so the wait is
    bounded by the check's deadline and every attempt is visible in the run's output.
    """
    host, _, port = event["bootstrap"].split(",")[0].rpartition(":")
    t0 = time.monotonic()
    try:
        s = socket.create_connection((host, int(port)), timeout=float(event.get("timeout_s", 10)))
    except Exception as exc:
        return {"ok": True, "connected": False, "seconds": round(time.monotonic() - t0, 2),
                "target": "%s:%s" % (host, port),
                "error": "%s: errno=%s %s" % (type(exc).__name__,
                                              getattr(exc, "errno", None), exc)}
    out = {"ok": True, "connected": True, "seconds": round(time.monotonic() - t0, 2),
           "target": "%s:%s" % (host, port), "peer": s.getpeername()[0]}
    # A TLS handshake, without verifying the broker's identity.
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


def _kafka_ready(event):
    """ONE short attempt at a real Kafka ADMIN PROTOCOL call. The second half of the barrier.

    A completed TCP handshake is not enough: after `tcp_ready` succeeds, `KafkaAdminClient(...)` can
    still connect and then have `create_topics` time out with KafkaConnectionError. So the barrier
    has to be an operation the broker actually SERVES rather than a socket that accepts.

    The operation is a METADATA fetch (`list_topics`), deliberately not `describe_cluster`:
    kafka-python 3.0.10's `describe_cluster()` raises `KeyError: 'endpoint_type'` against MSK
    Serverless, because it indexes a field this broker's DescribeCluster response does not carry.
    That is a client/broker incompatibility, not a readiness signal, so it cannot be the barrier.

    A single attempt with no internal retry: the caller polls it, so the wait is bounded by the
    check's deadline and every attempt is visible in the run's output.
    """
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


def _conn(event):
    """kafka-python connection kwargs; MSK IAM authenticates as an OAUTHBEARER token from the
    caller's provider. api_version_auto_timeout_ms is not a KafkaAdminClient config in kafka-python
    3.0.10 (it raises KafkaConfigurationError), so it is never passed."""
    kw = {"bootstrap_servers": event["bootstrap"].split(","),
          "security_protocol": event.get("security_protocol", "SASL_SSL"),
          "ssl_context": _tls_context(),
          "sasl_mechanism": event.get("sasl_mechanism", "AWS_MSK_IAM"),
          "request_timeout_ms": int(event.get("request_timeout_ms", 60000))}
    if kw["sasl_mechanism"] == "AWS_MSK_IAM":
        kw.update(sasl_mechanism="OAUTHBEARER", sasl_oauth_token_provider=event["token_provider"])
    return kw


def _connect_errors():
    """Only the errors that a not-yet-accepting broker actually raises.

    Deliberately NOT `Exception`. A KafkaConfigurationError is deterministic, and retrying it
    burns the whole budget to reach the same answer instead of reporting the config error.

    Resolved by NAME rather than imported, because the names moved: `NoBrokersAvailable`, the
    class kafka-python 2.x raises, does not exist in kafka-python 3.0.10, whose equivalents are
    MetadataEmptyBrokerList and NodeNotReadyError, and a hard import of it would fail the whole op.
    getattr keeps a version rename from being fatal, and the assertion keeps it from silently
    degrading into "retry nothing".
    """
    import kafka.errors as ke
    wanted = ("KafkaConnectionError", "KafkaTimeoutError", "MetadataEmptyBrokerList",
              "NodeNotReadyError", "NoBrokersAvailable")
    found = tuple(getattr(ke, n) for n in wanted if hasattr(ke, n))
    assert len(found) >= 2, "kafka.errors exposes none of %r" % (wanted,)
    return found + (OSError,)


def _retry(fn, budget_s):
    """Call fn() until it stops raising a CONNECTION error or budget_s runs out.

    A cluster MSK reports ACTIVE, with GetBootstrapBrokers already answering, does not
    necessarily accept TCP yet, so one attempt decides the verdict by luck. Every attempt is
    reported so a genuine failure names what was tried.
    """
    end = time.monotonic() + budget_s
    attempts = []
    while True:
        try:
            return fn(), attempts
        except _connect_errors() as exc:
            attempts.append("%s: %s" % (type(exc).__name__, exc))
            if time.monotonic() >= end:
                raise
            time.sleep(2)


def _admin(event, budget_s):
    """Create the topic over the native admin protocol, then read the broker's own view back.

    Every step after the connect records into `out` and any exception is CAUGHT and attached to
    it, rather than escaping to `handler`: on an escape the caller would receive only
    stage='handler' and lose the connect attempts, the topic list and everything else the op had
    already established.
    """
    from kafka.admin import ConfigResource, ConfigResourceType, KafkaAdminClient, NewTopic
    from kafka.errors import TopicAlreadyExistsError
    out = {"ok": False, "stage": "connect"}
    admin, out["connect_attempts"] = _retry(lambda: KafkaAdminClient(**_conn(event)), budget_s)
    try:
        out["stage"] = "create_topic"
        topic = event["topic"]

        def _create():
            try:
                admin.create_topics([NewTopic(
                    name=topic, num_partitions=int(event.get("partitions", 1)),
                    replication_factor=int(event.get("replication", -1)),
                    topic_configs=event.get("topic_configs") or None)])
            except TopicAlreadyExistsError:
                out["already_existed"] = True

        # CreateTopics is retried on CONNECTION errors, not just the initial connect. Measured:
        # with both readiness barriers already green, a 3-partition CreateTopics still came back
        # KafkaConnectionError: Connection timed out — a freshly reachable Serverless broker does
        # not serve every admin request immediately. Retrying is safe because a create that already
        # landed raises TopicAlreadyExistsError, which is absorbed above.
        _, out["create_attempts"] = _retry(_create, min(budget_s, 180))
        # CreateTopicsResponse only says the broker ACCEPTED the create. Propagating the topic into
        # the metadata cache and electing a leader for every partition lags behind it, so
        # list_topics() straight afterwards legitimately returns a list without the new topic, more
        # often for a multi-partition topic. wait_for_topics
        # polls describe_topics until every partition has error_code 0 AND a leader, which is both
        # the race fix and a stronger precondition than "the name appears".
        out["stage"] = "wait_for_topics"
        try:
            admin.wait_for_topics([topic], timeout_ms=int(event.get("topic_wait_ms", 60000)))
            out["topic_ready"] = True
        except Exception as exc:
            out["topic_ready"] = False
            out["wait_for_topics_error"] = "%s: %s" % (type(exc).__name__, exc)
        # DescribeTopics is a DIRECT query for this topic; list_topics() is a read of the client's
        # CACHED cluster metadata and is not a reliable witness that the topic exists. Measured:
        # with wait_for_topics already green and describe_configs returning the topic's full
        # config, list_topics() still returned [] — so asserting on it failed a check whose topic
        # demonstrably existed. Partition count and per-partition leaders come from here too,
        # which is strictly stronger than "the name appeared in a list".
        out["stage"] = "describe_topics"
        try:
            described = admin.describe_topics(topics=[topic])
            out["described"] = [
                {"name": t.get("name"), "error_code": t.get("error_code"),
                 "n_partitions": len(t.get("partitions") or []),
                 "leaders": sorted(p.get("leader_id") for p in (t.get("partitions") or []))}
                for t in (described or [])]
        except Exception as exc:
            out["describe_topics_error"] = "%s: %s" % (type(exc).__name__, exc)
        out["stage"] = "list_topics"
        out["topics"] = sorted(admin.list_topics())
        # describe_configs is isolated because only the topic-config check asserts on it: a
        # surprise in its response shape must not cost the five checks that never look at it.
        out["stage"] = "describe_configs"
        try:
            # kafka-python 3.0.10 returns a DICT here, not response objects:
            #   {resource_type: {resource_name: {config_name: {"value": ..., ...}}}}
            # Iterating it yields the resource-type STRINGS, which is why treating the result as a
            # list of responses raised AttributeError: 'str' object has no attribute 'resources'.
            # config_filter='all' rather than the default 'modified', so a config that happens to
            # equal the broker default is still reported instead of silently missing.
            raw = admin.describe_configs(
                [ConfigResource(ConfigResourceType.TOPIC, topic)], config_filter="all")
            entries = (raw.get("topic") or {}).get(topic) or {}
            out["topic_configs"] = {
                name: (cfg.get("value") if isinstance(cfg, dict) else cfg)
                for name, cfg in entries.items()}
        except Exception as exc:
            out["describe_configs_error"] = "%s: %s" % (type(exc).__name__, exc)
        out["stage"] = "describe_cluster"
        try:
            dc = admin.describe_cluster()
            out["cluster"] = {
                "cluster_id": dc.get("cluster_id"), "controller_id": dc.get("controller_id"),
                "brokers": [{"node_id": b.get("node_id"), "host": b.get("host"),
                             "port": b.get("port")} for b in dc.get("brokers") or []]}
        except Exception as exc:
            out["describe_cluster_error"] = "%s: %s" % (type(exc).__name__, exc)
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
    """Produce records and return the metadata the BROKER assigned to each one."""
    from kafka import KafkaProducer
    out = {"ok": False, "stage": "connect"}
    kw = _conn(event)
    if event.get("max_request_size"):
        kw["max_request_size"] = int(event["max_request_size"])
    # kafka-python 3.0.10 defaults enable_idempotence to TRUE, which makes the producer call
    # InitProducerId before its first send. On MSK that is authorized at CLUSTER scope, so an
    # identity without write permission is refused there with CLUSTER_AUTHORIZATION_FAILED (31)
    # and never reaches the TOPIC-scoped decision. A check about topic-level authorization
    # therefore has to be able to turn it off.
    if "enable_idempotence" in event:
        kw["enable_idempotence"] = bool(event["enable_idempotence"])
    # acks='all', not the default: with acks=1 the leader appends and acks at once but the HIGH
    # WATERMARK does not advance until the replica has caught up, and a consumer may only read up
    # to the high watermark. An acks=1 produce followed by a fetch legitimately returns an offset
    # and ZERO readable records.
    kw["acks"] = "all"
    prod, out["connect_attempts"] = _retry(lambda: KafkaProducer(**kw), budget_s)
    try:
        out["stage"] = "send"
        futures = []
        for rec in event["records"]:
            futures.append(prod.send(
                event["topic"],
                key=None if rec[0] is None else base64.b64decode(rec[0]),
                value=None if rec[1] is None else base64.b64decode(rec[1]),
                partition=(rec[2] if len(rec) > 2 else None)))
        try:
            prod.flush(timeout=90)
        except Exception as exc:
            out["flush_error"] = "%s: %s" % (type(exc).__name__, exc)
        meta, errors = [], []
        for i, f in enumerate(futures):
            try:
                m = f.get(timeout=60)
                meta.append({"i": i, "partition": m.partition, "offset": m.offset})
            except Exception as exc:
                # The per-record failure is a RETURN VALUE, never a raise: a negative check needs
                # the Kafka error NAME, which an exception escaping the op would lose.
                # The Kafka PROTOCOL error name and code, not just the Python class:
                # kafka-python carries them on the exception class as .message/.errno, and a
                # class name is not an error code. `kafka_errno` is what distinguishes a
                # broker-side refusal from a client-side one, which raises the same class with
                # no protocol code behind it.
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


def _consume(event, budget_s):
    """Read the log from the beginning and return every record, with its coordinates."""
    from kafka import KafkaConsumer, OffsetAndMetadata, TopicPartition
    out = {"ok": False, "stage": "connect"}
    kw = _conn(event)
    kw.update(auto_offset_reset="earliest", enable_auto_commit=False,
              consumer_timeout_ms=int(event.get("consumer_timeout_ms", 30000)))
    if event.get("group_id"):
        kw["group_id"] = event["group_id"]
    cons, out["connect_attempts"] = _retry(lambda: KafkaConsumer(**kw), budget_s)
    try:
        topic = event["topic"]
        out["stage"] = "assign"
        recs = []
        # Read BEFORE the join loop, because that loop drains too and must honour the same cap. A
        # bare poll() returns up to 500 records, so an uncapped join-loop drain hands back far more
        # than was asked for, which would break a check whose subject is that a consumer sees
        # exactly its share.
        want = int(event.get("max_records", 100))

        def _drain(batch):
            """Accumulate every record a poll returned.

            EVERY poll must drain into `recs`, including the ones whose only purpose is to drive
            the group join below. A poll that is called for its side effect and whose return value
            is dropped silently CONSUMES those records and advances the consumer's position past
            them: on a one-record topic the read loop would then report 0 records with
            beginning_offset 0, end_offset 1 and position 1, which reads like a broker that stored
            nothing.
            """
            for _tp, msgs in batch.items():
                for m in msgs:
                    if len(recs) >= want:
                        return
                    recs.append({
                        "partition": m.partition, "offset": m.offset, "timestamp": m.timestamp,
                        # base64 so a NULL value and an EMPTY one stay distinguishable in
                        # transit: JSON cannot carry b"" apart from None otherwise.
                        "key": None if m.key is None else base64.b64encode(m.key).decode(),
                        "value": None if m.value is None else base64.b64encode(m.value).decode()})

        cons.subscribe([topic])
        # Drive the subscription to an assignment before reporting offsets, so an empty result is
        # a fact about the log rather than about a subscription that was never assigned.
        end = time.monotonic() + 90
        while not cons.assignment() and time.monotonic() < end:
            _drain(cons.poll(timeout_ms=1000))
        out["assignment"] = sorted("%s:%d" % (tp.topic, tp.partition) for tp in cons.assignment())
        out["partitions"] = sorted(cons.partitions_for_topic(topic) or [])
        ends = cons.end_offsets([TopicPartition(topic, p) for p in out["partitions"]])
        out["end_offsets"] = {"%d" % tp.partition: o for tp, o in ends.items()}
        # Where the consumer believes it is, before any data is read. If a poll returns nothing,
        # this is what distinguishes "the log is empty" from "this consumer is positioned past the
        # records" — the two explanations for an empty read, with opposite causes.
        out["positions"] = {}
        for tp in sorted(cons.assignment(), key=lambda t: t.partition):
            try:
                out["positions"]["%d" % tp.partition] = cons.position(tp)
            except Exception as exc:
                out["positions"]["%d" % tp.partition] = "error: %s" % (exc,)
        try:
            out["beginning_offsets"] = {
                "%d" % tp.partition: o for tp, o in cons.beginning_offsets(
                    [TopicPartition(topic, p) for p in out["partitions"]]).items()}
        except Exception as exc:
            out["beginning_offsets_error"] = str(exc)
        out["stage"] = "poll"
        polls = 0
        deadline = time.monotonic() + float(event.get("poll_budget_s", 60))
        while len(recs) < want and time.monotonic() < deadline:
            polls += 1
            _drain(cons.poll(timeout_ms=2000, max_records=want - len(recs)))
        out["polls"] = polls
        out["records"] = recs
        if event.get("commit_through") is not None:
            n = int(event["commit_through"])
            by_tp = {}
            for r in recs[:n]:
                tp = TopicPartition(topic, r["partition"])
                by_tp[tp] = max(by_tp.get(tp, -1), r["offset"])
            cons.commit({tp: OffsetAndMetadata(o + 1, "", -1) for tp, o in by_tp.items()})
            out["committed"] = {"%d" % tp.partition: o + 1 for tp, o in by_tp.items()}
        out["ok"] = True
        out["stage"] = None
    finally:
        try:
            cons.close()
        except Exception:
            pass
    return out


def _produce_concurrent(event, budget_s):
    """N independent producers, each with its OWN client and connection, writing at once.

    One producer per thread deliberately: kafka-python's KafkaProducer is internally batched and
    thread-safe, so sharing one would serialise the writes through a single connection and test
    nothing about contention. Separate clients mean separate TCP sessions to the broker, which is
    what a concurrency claim about the log needs.
    """
    import concurrent.futures
    from kafka import KafkaProducer
    n = int(event.get("producers", 4))
    per = int(event.get("per_producer", 25))
    topic = event["topic"]
    prefix = event.get("value_prefix", "sim2real-")

    def one(pid):
        out = {"producer": pid, "metadata": [], "errors": []}
        kw = _conn(event)
        kw["acks"] = "all"
        prod, out["connect_attempts"] = _retry(lambda: KafkaProducer(**kw), budget_s)
        try:
            futs = []
            for i in range(per):
                key = ("p%d" % pid).encode()
                val = ("%sp%d-%03d" % (prefix, pid, i)).encode()
                futs.append((i, prod.send(topic, key=key, value=val)))
            try:
                prod.flush(timeout=90)
            except Exception as exc:
                out["flush_error"] = "%s: %s" % (type(exc).__name__, exc)
            for i, f in futs:
                try:
                    m = f.get(timeout=60)
                    out["metadata"].append({"i": i, "partition": m.partition, "offset": m.offset})
                except Exception as exc:
                    out["errors"].append({"i": i, "type": type(exc).__name__, "error": str(exc)})
        finally:
            try:
                prod.close(timeout=15)
            except Exception:
                pass
        return out

    res = {"ok": False, "stage": "produce_concurrent"}
    with concurrent.futures.ThreadPoolExecutor(max_workers=n) as pool:
        res["producers"] = list(pool.map(one, range(n)))
    res["ok"] = all(not p["errors"] for p in res["producers"])
    res["stage"] = None if res["ok"] else "produce_concurrent"
    return res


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
        fn = {"admin": _admin, "produce": _produce, "consume": _consume,
              "produce_concurrent": _produce_concurrent}.get(op)
        if fn is None:
            return {"ok": False, "stage": "dispatch", "error": "unknown op %r" % (op,)}
        return fn(event, budget)
    except Exception as exc:
        return {"ok": False, "stage": "handler", "type": type(exc).__name__,
                "error": "%s: %s" % (type(exc).__name__, exc),
                "traceback": traceback.format_exc()[-1500:]}
'''


def _dp_fail(msg: str) -> AssertionError:
    """A data-plane failure, returned rather than raised so call sites keep `from exc` chaining."""
    return AssertionError(f"{DATAPLANE_MARKER}: {msg}")


def _code_of(exc: ClientError) -> str:
    """The error code with its Exception/Fault suffix stripped; compare against the base form."""
    code = exc.response.get("Error", {}).get("Code") or ""
    for suffix in ("Exception", "Fault"):
        if code.endswith(suffix) and len(code) > len(suffix):
            return code[: -len(suffix)]
    return code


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
    """Poll `probe` until `predicate`; returns the last observation, or None on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            return None
        time.sleep(interval_s)


# ---- the network -----------------------------------------------------------------------------


def _network(ctx, ec2, ports=(_IAM_PORT,)) -> dict:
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


def _iam_token_provider(client):
    """An OAUTHBEARER token provider for MSK IAM: a SigV4-presigned kafka-cluster:Connect URL,
    base64url-encoded, signed with the credentials ``client`` uses."""
    from botocore.auth import SigV4QueryAuth
    from botocore.awsrequest import AWSRequest

    try:
        from kafka.net.sasl.oauth import AbstractTokenProvider
    except ImportError:  # kafka-python before 3.0
        from kafka.sasl.oauth import AbstractTokenProvider

    region = client.meta.region_name
    credentials = client._request_signer._credentials

    class _Provider(AbstractTokenProvider):
        akid_tail = None

        def token(self):
            request = AWSRequest(
                method="GET", url=f"https://kafka.{region}.amazonaws.com/?Action=kafka-cluster%3AConnect"
            )
            frozen = credentials.get_frozen_credentials()
            self.akid_tail = frozen.access_key[-4:]
            SigV4QueryAuth(frozen, "kafka-cluster", region, expires=900).add_auth(request)
            signed = request.url + "&User-Agent=sim2real-kafka-check"
            return base64.urlsafe_b64encode(signed.encode()).decode().rstrip("=")

    return _Provider()


def _invoke(ctx, payload: dict, kafka=None) -> dict:
    """Run one handler op in this process, on the in-VPC runner, and return its result.

    The event and the result round-trip through JSON; MSK IAM signs with ``kafka``'s credentials,
    by default the run's own.
    """
    if not _HANDLER_NS:
        exec(compile(_HANDLER_SRC, "<msk-ops>", "exec"), _HANDLER_NS)  # noqa: S102
    event = json.loads(json.dumps(payload))
    provider = _iam_token_provider(kafka or ctx.client("kafka"))
    event["token_provider"] = provider
    left = ctx.time_left()
    budget = _FN_TIMEOUT_S if left is None else max(1.0, min(_FN_TIMEOUT_S, left - 5.0))
    out = _HANDLER_NS["handler"](event, _Remaining(budget))
    out = json.loads(json.dumps(out))
    if kafka is not None:
        # The access key's last four characters, never the key: the identity the op signed as.
        out["assumed_identity"] = {"akid_tail": provider.akid_tail}
    # Printed so a later failure can be attributed after the cluster is gone.
    summary = {k: v for k, v in out.items() if k != "records"}
    if "records" in out:
        summary["n_records"] = len(out["records"])
    print(f"[check] op={payload.get('op')!r} -> {json.dumps(summary, default=str)[:1200]}")
    return out


# ---- the cluster -----------------------------------------------------------------------------


def _create_serverless_cluster(ctx, msk, net: dict) -> str:
    """An MSK Serverless cluster with SASL/IAM, its delete registered immediately.

    Serverless reaches ACTIVE in minutes, whereas a provisioned cluster takes 15-30.
    """
    name = ctx.unique_name("sim2real-behav-kdp-")
    arn = msk.create_cluster_v2(
        ClusterName=name,
        Serverless={"VpcConfigs": [{"SubnetIds": net["subnet_ids"],
                                    "SecurityGroupIds": [net["sg_id"]]}],
                    "ClientAuthentication": {"Sasl": {"Iam": {"Enabled": True}}}},
        Tags={t["Key"]: t["Value"] for t in _MANAGED_TAGS})["ClusterArn"]
    # Registered before the ACTIVE poll so a timeout cannot strand the billable cluster.
    ctx.on_cleanup(lambda: _delete_cluster(msk, arn))
    return arn


#: How long teardown waits for a deleted cluster to be gone: its ENIs hold the security group,
#: whose delete follows, until then.
_CLUSTER_GONE_S = 1100


def _delete_cluster(msk, arn: str) -> None:
    """DeleteCluster, then wait until the cluster is gone."""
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
            f"DeleteCluster on {arn} left the cluster in place past the bounded "
            f"wait; still {_state()!r}")


def _routed(ctx, bootstrap: str, port: int | None = None) -> str:
    """The bootstrap string with each broker routed through ctx.endpoint_host, at ``port``."""
    pairs = (b.rpartition(":")[::2] for b in bootstrap.split(","))
    return ",".join("%s:%d" % ctx.endpoint_host(h, port or int(p)) for h, p in pairs)


def _bootstrap(ctx, msk, arn: str) -> str:
    """The SASL/IAM bootstrap string, polled: GetBootstrapBrokers can answer before the endpoint
    is published even on a cluster that already reports ACTIVE."""
    resp = _poll(lambda: msk.get_bootstrap_brokers(ClusterArn=arn),
                 lambda r: bool(r.get("BootstrapBrokerStringSaslIam")),
                 timeout_s=_budget_s(ctx, 180), interval_s=2)
    if resp is None:
        if _budget_spent(ctx):
            raise TimeoutError(f"{arn} publishing a BootstrapBrokerStringSaslIam: the run budget ended first; not graded")
        raise _dp_fail(
            f"{arn} is ACTIVE but never published a BootstrapBrokerStringSaslIam; the keys it "
            f"offered were {sorted(k for k in msk.get_bootstrap_brokers(ClusterArn=arn) if k.startswith('Bootstrap'))!r}")
    return resp["BootstrapBrokerStringSaslIam"]


def _await_data_plane(ctx, bootstrap: str) -> dict:
    """Poll until the bootstrap endpoint accepts TCP and then serves the Kafka admin protocol.

    An MSK endpoint accepts connections minutes after the cluster reports ACTIVE; the poll runs on
    this check's deadline, and an endpoint that never accepts fails the check."""
    deadline = time.monotonic() + _budget_s(ctx, 900)
    t0 = time.monotonic()

    # TCP (and TLS) handshake first: separates "nothing is listening" from "not serving".
    tcp = {}
    while time.monotonic() < deadline:
        tcp = _invoke(ctx, {"op": "tcp_ready", "bootstrap": bootstrap, "timeout_s": 10})
        if tcp.get("connected"):
            print(f"[check] endpoint accepted TCP at t+{time.monotonic() - t0:.0f}s after ACTIVE: "
                  f"{tcp.get('target')!r} peer={tcp.get('peer')!r} "
                  f"tls={tcp.get('tls_version')!r}")
            break
        time.sleep(2)
    else:
        if _budget_spent(ctx):
            raise TimeoutError(f"{bootstrap} accepting a TCP connection: the run budget ended first; not graded")
        raise _dp_fail(
            f"{bootstrap} was advertised by an ACTIVE cluster but never accepted a TCP connection "
            f"in {time.monotonic() - t0:.0f}s from the in-VPC runner, which the cluster's security "
            f"group admits on tcp/{_IAM_PORT}. Last: {tcp!r}")

    # An accepting socket is not a serving broker: admin calls can time out for tens of seconds
    # after TCP succeeds.
    last = {}
    while time.monotonic() < deadline:
        last = _invoke(ctx, {"op": "kafka_ready", "bootstrap": bootstrap,
                                      "security_protocol": "SASL_SSL",
                                      "sasl_mechanism": "AWS_MSK_IAM"})
        if last.get("serving"):
            print(f"[check] broker served the Kafka admin protocol at "
                  f"t+{time.monotonic() - t0:.0f}s after ACTIVE "
                  f"(metadata listed {last.get('n_topics')!r} topics)")
            return dict(tcp, **{"kafka_ready": last})
        time.sleep(2)
    if _budget_spent(ctx):
        raise TimeoutError(f"{bootstrap} serving the Kafka admin protocol: the run budget ended first; not graded")
    raise _dp_fail(
        f"{bootstrap} accepted TCP but never served a Kafka DescribeCluster over SASL/IAM within "
        f"{time.monotonic() - t0:.0f}s of the cluster reporting ACTIVE, from inside its own VPC. "
        f"A socket that accepts and a broker that answers are different things and this is the "
        f"second. Last attempt: {last!r}")


def _bring_up(ctx):
    """Create the cluster in the run's private network and wait until its endpoint serves Kafka.

    Returns (msk, cluster_arn, bootstrap).
    """
    ec2, msk = ctx.client("ec2"), ctx.client("kafka")
    net = _network(ctx, ec2)

    cluster_arn = _create_serverless_cluster(ctx, msk, net)
    desc = _poll(lambda: msk.describe_cluster_v2(ClusterArn=cluster_arn)["ClusterInfo"],
                 lambda d: d["State"] in ("ACTIVE", "FAILED"),
                 timeout_s=_budget_s(ctx, 900), interval_s=2)
    if desc is None:
        if _budget_spent(ctx):
            raise TimeoutError(f"{cluster_arn} leaving CREATING: the run budget ended first; not graded")
        raise AssertionError(
            f"{cluster_arn} never left CREATING within the bounded wait; last state was "
            f"{msk.describe_cluster_v2(ClusterArn=cluster_arn)['ClusterInfo']['State']!r}")
    assert desc["State"] == "ACTIVE", f"cluster is {desc['State']!r}: {desc.get('StateInfo')!r}"

    bootstrap = _bootstrap(ctx, msk, cluster_arn)
    assert bootstrap and all(e.rpartition(":")[2].isdigit() for e in bootstrap.split(",")), (
        f"BootstrapBrokerStringSaslIam was {bootstrap!r}, which is not a list of host:port "
        f"brokers, so no IAM-authenticated client can connect")

    # ACTIVE does not mean reachable on this service (see _await_data_plane).
    bootstrap = _routed(ctx, bootstrap)
    ready = _await_data_plane(ctx, bootstrap)
    # The listener speaks TLS; the broker's identity is not verified.
    assert ready.get("tls_version"), (
        f"the endpoint that accepted the connection did not complete a TLS handshake "
        f"(error {ready.get('tls_error')!r})")
    return msk, cluster_arn, bootstrap


def _create_topic(ctx, base, *, partitions=1, topic_configs=None):
    """Create the topic and assert DescribeTopics reports it error-free with a leader per partition.

    DescribeTopics, not list_topics(), which reads cached client metadata.
    """
    topic = base["topic"]
    admin = _invoke(ctx, dict(base, op="admin", partitions=partitions,
                                       topic_configs=topic_configs))
    if not admin.get("ok"):
        raise _dp_fail(
            f"the AdminClient could not create {topic!r} over SASL/IAM on "
            f"{base['bootstrap']!r} (stage {admin.get('stage')!r}): {admin.get('error')!r}; "
            f"connect attempts {admin.get('connect_attempts')!r}")
    assert admin.get("topic_ready"), (
        f"the broker never reported {topic!r} ready (every partition error-free with a leader) "
        f"after CreateTopics was accepted: {admin.get('wait_for_topics_error')!r}")
    described = admin.get("described") or []
    assert [d["name"] for d in described] == [topic], (
        f"DescribeTopics for {topic!r} returned {described!r} "
        f"(error {admin.get('describe_topics_error')!r})")
    assert described[0]["error_code"] == 0, (
        f"the broker describes {topic!r} with error_code {described[0]['error_code']!r}")
    assert described[0]["n_partitions"] == partitions, (
        f"the broker describes {topic!r} with {described[0]['n_partitions']!r} partitions, "
        f"not the {partitions!r} requested")
    assert all(leader is not None and leader >= 0 for leader in described[0]["leaders"]), (
        f"a partition of {topic!r} has no leader: {described[0]['leaders']!r}")
    return admin


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _unb64(s):
    return None if s is None else base64.b64decode(s)


@tags("axis:happy-path", "concern:data-plane", "dp:native", "plane:data", "cap:c3", "net:private")
def run(ctx) -> None:
    """Four concurrent producers writing 25 records each leave 100 records at distinct (partition,
    offset) coordinates, each producer's sequence in order; Kafka orders per producer, not globally.
    """
    _msk, _arn, bootstrap = _bring_up(ctx)
    topic = ctx.unique_name("sim2real-behav-kdp-topic-")
    base = {"bootstrap": bootstrap, "topic": topic,
            "security_protocol": "SASL_SSL", "sasl_mechanism": "AWS_MSK_IAM"}
    _create_topic(ctx, base, partitions=3)

    n_producers, per_producer = 4, 25
    total = n_producers * per_producer
    prod = _invoke(ctx, dict(base, op="produce_concurrent", producers=n_producers,
                                      per_producer=per_producer, value_prefix="sim2real-"))
    if not prod.get("ok"):
        raise _dp_fail(
            f"{n_producers} concurrent producers could not all write to {topic!r}: "
            f"{[(p['producer'], p['errors']) for p in prod.get('producers', []) if p['errors']]!r}")

    # The coordinates the BROKER handed each producer, before anything is read back.
    acked = [(m["partition"], m["offset"])
             for p in prod["producers"] for m in p["metadata"]]
    assert len(acked) == total, f"the brokers acked {len(acked)!r} of {total!r} sends"
    assert len(set(acked)) == total, (
        f"{total - len(set(acked))!r} (partition, offset) coordinates were handed out more than "
        f"once at produce time, so two records were told they own the same slot in the log")

    cons = _invoke(ctx, dict(base, op="consume", max_records=total, poll_budget_s=120,
                                      group_id=ctx.unique_name("sim2real-behav-kdp-group-")))
    if not cons.get("ok"):
        raise _dp_fail(f"consuming from {topic!r} failed (stage {cons.get('stage')!r}): "
                       f"{cons.get('error')!r}")
    got = cons["records"]

    assert len(got) == total, (
        f"consumed {len(got)!r} of {total!r}; end offsets were {cons['end_offsets']!r}")
    assert len({(r["partition"], r["offset"]) for r in got}) == total, (
        f"{total - len({(r['partition'], r['offset']) for r in got})!r} duplicate coordinates in "
        f"the log after {n_producers} concurrent producers")

    counts, ordinals = {}, {}
    for r in got:
        pid, ordinal = _unb64(r["value"]).rsplit(b"p", 1)[1].split(b"-")
        counts[int(pid)] = counts.get(int(pid), 0) + 1
        ordinals.setdefault(int(pid), []).append(int(ordinal))
    assert counts == {p: per_producer for p in range(n_producers)}, (
        f"per-producer record counts were {counts!r}, expected {per_producer!r} each — a "
        f"concurrent append was lost")
    assert ordinals == {p: list(range(per_producer)) for p in range(n_producers)}, (
        f"a producer's own sequence was reordered in the log: "
        f"{ {p: o for p, o in ordinals.items() if o != list(range(per_producer))} !r}")
    assert sum(cons["end_offsets"].values()) == total, (
        f"the broker's own end offsets sum to {sum(cons['end_offsets'].values())!r}, not "
        f"{total!r}: {cons['end_offsets']!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
