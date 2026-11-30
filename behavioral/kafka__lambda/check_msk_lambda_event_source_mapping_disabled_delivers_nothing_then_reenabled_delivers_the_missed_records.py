"""msk-lambda-event-source-mapping-disabled-delivers-nothing-then-reenabled-delivers-the-missed-records."""

from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.config import Config as BotoConfig
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "msk-lambda-event-source-mapping-disabled-delivers-nothing-then-reenabled-delivers-the-missed-records"
GROUP = "native-dataplane-event-source"
SERVICES = ["kafka", "lambda"]

# MSK Serverless speaks SASL/IAM over TLS on 9098 and offers no other listener at all -- no SCRAM,
# no mTLS, no PLAINTEXT -- which is why this is the only port the cluster's security group admits.
_IAM_PORT = 9098

# The longest one handler op may run; the handler's retry budget is shorter (see handler()).
_FN_TIMEOUT_S = 300

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real", "Value": "kafka-dataplane"},
]


# Marks a data-plane fidelity failure. Needed because the failure messages carry the probe's errno
# text (`Connection refused` / `timed out`), which would otherwise read as an environment error.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


# Real MSK brokers resolve only to addresses inside the cluster's own VPC, so the ops run on the
# in-VPC runner with kafka-python, the client a customer uses: the SASL/IAM handshake, the record
# format and the consumer-group protocol are the real ones. The handler makes no assertions and
# never raises; every failure is a return value asserted on in this file.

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

    Deliberately NOT `Exception`. A KafkaConfigurationError is deterministic and retrying it
    burns the whole budget to reach the same answer. Resolved by NAME rather than imported,
    because the names moved: `NoBrokersAvailable` DOES NOT EXIST in kafka-python 3.0.10, and a
    hard import of it raises ImportError inside the handler and takes the whole op down.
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
    necessarily accept TCP yet, so one attempt decides the verdict by luck.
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
            time.sleep(5)


def _err(exc):
    """Every name a refusal has, including the PROTOCOL name of a WRAPPED cause.

    The wrapped cause is the load-bearing part. kafka-python 3.0.10 converts an OffsetCommit
    refused with ILLEGAL_GENERATION or UNKNOWN_MEMBER_ID into `CommitFailedError(cause())`
    (kafka/coordinator/consumer.py:1034), and `CommitFailedError` itself carries neither `errno`
    nor `message` -- so a check that reads only the outer class name cannot name the Kafka
    protocol error at all, and would have to assert on a Python class name instead of on the wire.
    `args[0]` is the original error INSTANCE, whose class carries `.errno` and `.message`.
    """
    out = {"type": type(exc).__name__, "error": str(exc)[:400],
           "kafka_error": getattr(exc, "message", None),
           "kafka_errno": getattr(exc, "errno", None),
           "cause_type": None, "cause_kafka_error": None, "cause_kafka_errno": None}
    for arg in getattr(exc, "args", ()) or ():
        if isinstance(arg, BaseException):
            out["cause_type"] = type(arg).__name__
            out["cause_kafka_error"] = getattr(arg, "message", None)
            out["cause_kafka_errno"] = getattr(arg, "errno", None)
            break
    return out


def _kafka_ready(event):
    """ONE short attempt at a real Kafka ADMIN PROTOCOL call. The second half of the barrier.

    A completed TCP handshake is not enough: after `tcp_ready` succeeds, `KafkaAdminClient(...)` can
    still connect and then have `create_topics` time out with KafkaConnectionError.

    The operation is a METADATA fetch (`list_topics`), deliberately not `describe_cluster`:
    kafka-python 3.0.10's `describe_cluster()` raises `KeyError: 'endpoint_type'` against MSK
    Serverless, which made the wait unsatisfiable on a cluster that was in fact ready.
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


def _admin(event, budget_s):
    """Create the topic over the native admin protocol, then read the broker's own view back."""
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

        # CreateTopics is retried on CONNECTION errors, not just the initial connect: with both
        # readiness barriers green a 3-partition CreateTopics still came back
        # KafkaConnectionError. Retrying is safe because a create that already landed raises
        # TopicAlreadyExistsError, which is absorbed above.
        _, out["create_attempts"] = _retry(_create, min(budget_s, 180))
        out["stage"] = "wait_for_topics"
        try:
            admin.wait_for_topics([topic], timeout_ms=int(event.get("topic_wait_ms", 60000)))
            out["topic_ready"] = True
        except Exception as exc:
            out["topic_ready"] = False
            out["wait_for_topics_error"] = "%s: %s" % (type(exc).__name__, exc)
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
        out["stage"] = "describe_configs"
        try:
            # kafka-python 3.0.10 returns a DICT here, not response objects:
            #   {resource_type: {resource_name: {config_name: {"value": ..., ...}}}}
            raw = admin.describe_configs(
                [ConfigResource(ConfigResourceType.TOPIC, topic)], config_filter="all")
            entries = (raw.get("topic") or {}).get(topic) or {}
            out["topic_configs"] = {
                name: (cfg.get("value") if isinstance(cfg, dict) else cfg)
                for name, cfg in entries.items()}
        except Exception as exc:
            out["describe_configs_error"] = "%s: %s" % (type(exc).__name__, exc)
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


def _rec(m):
    """One consumed record. Bytes are base64 so a NULL value and an EMPTY one stay
    distinguishable in transit: JSON cannot otherwise carry b"" apart from None."""
    hdrs = []
    for hk, hv in (m.headers or []):
        hdrs.append([hk, None if hv is None else base64.b64encode(hv).decode()])
    return {"partition": m.partition, "offset": m.offset, "timestamp": m.timestamp,
            "timestamp_type": m.timestamp_type,
            "key": None if m.key is None else base64.b64encode(m.key).decode(),
            "value": None if m.value is None else base64.b64encode(m.value).decode(),
            "headers": hdrs}


def _read(event, budget_s):
    """Read a partition from its beginning at a chosen isolation level. ASSIGN, never subscribe.

    Assignment rather than a consumer group is deliberate and it is what makes an EMPTY result
    trustworthy. A subscribing consumer's empty read has two explanations -- an empty log, or a
    group join that never completed -- and only one of them is about the broker. With an explicit
    assign() plus seek_to_beginning() the consumer's position is a fact this code set, so zero
    records means the broker served zero records at those coordinates.

    The poll loop always runs to its deadline when it has not reached `max_records`, so proving an
    ABSENCE costs the full `poll_budget_s` rather than returning early on the first empty batch.
    """
    from kafka import KafkaConsumer, TopicPartition
    out = {"ok": False, "stage": "connect"}
    kw = _conn(event)
    kw.update(enable_auto_commit=False,
              isolation_level=event.get("isolation_level", "read_uncommitted"),
              consumer_timeout_ms=int(event.get("consumer_timeout_ms", 4000)))
    cons, out["connect_attempts"] = _retry(lambda: KafkaConsumer(**kw), budget_s)
    try:
        topic = event["topic"]
        parts = [int(p) for p in (event.get("partitions") or [0])]
        tps = [TopicPartition(topic, p) for p in parts]
        out["isolation_level"] = kw["isolation_level"]
        out["stage"] = "assign"
        cons.assign(tps)
        cons.seek_to_beginning(*tps)
        out["positions"] = {"%d" % tp.partition: cons.position(tp) for tp in tps}
        # end_offsets/beginning_offsets go through ListOffsets, which on this client carries the
        # consumer's own isolation_level -- so for a read_committed consumer the "end" is the LAST
        # STABLE OFFSET and for a read_uncommitted one it is the HIGH WATERMARK. Both are reported
        # because the difference between them is the whole subject of the transactional check.
        out["stage"] = "offsets"
        out["end_offsets"] = {"%d" % tp.partition: o
                              for tp, o in cons.end_offsets(tps).items()}
        out["beginning_offsets"] = {"%d" % tp.partition: o
                                    for tp, o in cons.beginning_offsets(tps).items()}
        out["stage"] = "poll"
        recs = []
        want = int(event.get("max_records", 200))
        polls = 0
        deadline = time.monotonic() + float(event.get("poll_budget_s", 20))
        while len(recs) < want and time.monotonic() < deadline:
            polls += 1
            for _tp, msgs in cons.poll(timeout_ms=1500, max_records=want - len(recs)).items():
                for m in msgs:
                    if len(recs) < want:
                        recs.append(_rec(m))
        out["polls"] = polls
        out["records"] = recs
        out["ok"] = True
        out["stage"] = None
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
        out["traceback"] = traceback.format_exc()[-900:]
    finally:
        try:
            cons.close()
        except Exception:
            pass
    return out


def _offsets(event, budget_s):
    """ListOffsets EARLIEST and LATEST at BOTH isolation levels, from the ADMIN protocol.

    This is the sharpest instrument in the transactional check and the reason the admin client is
    used rather than a consumer: `ListOffsets(LATEST)` answers with the HIGH WATERMARK under
    read_uncommitted and with the LAST STABLE OFFSET under read_committed. Identical request
    coordinates, one flag apart, two different numbers -- which no recorded response can
    reproduce, because nothing else in the request distinguishes them.
    """
    from kafka import IsolationLevel, OffsetSpec, TopicPartition
    from kafka.admin import KafkaAdminClient
    out = {"ok": False, "stage": "connect"}
    admin, out["connect_attempts"] = _retry(lambda: KafkaAdminClient(**_conn(event)), budget_s)
    try:
        topic = event["topic"]
        parts = [int(p) for p in (event.get("partitions") or [0])]
        out["stage"] = "list_partition_offsets"
        res = {}
        for lvl_name, lvl in (("read_uncommitted", IsolationLevel.READ_UNCOMMITTED),
                              ("read_committed", IsolationLevel.READ_COMMITTED)):
            res[lvl_name] = {}
            for spec_name, spec in (("latest", OffsetSpec.LATEST),
                                    ("earliest", OffsetSpec.EARLIEST)):
                got = admin.list_partition_offsets(
                    {TopicPartition(topic, p): spec for p in parts}, isolation_level=lvl)
                res[lvl_name][spec_name] = {"%d" % tp.partition: ot.offset
                                            for tp, ot in got.items()}
        out["offsets"] = res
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
    """Produce records with keys, explicit partitions and HEADERS, returning broker coordinates.

    `acks='all'`, not the default: with acks=1 the leader appends and acks at once but the HIGH
    WATERMARK does not advance until the replica has caught up, and neither a consumer nor a
    Lambda event-source poller may read past it -- so an acks=1 produce followed by a fetch
    legitimately returns an offset and ZERO readable records.
    """
    from kafka import KafkaProducer
    out = {"ok": False, "stage": "connect"}
    kw = _conn(event)
    kw["acks"] = "all"
    prod, out["connect_attempts"] = _retry(lambda: KafkaProducer(**kw), budget_s)
    try:
        out["stage"] = "send"
        futures = []
        for rec in event["records"]:
            hdrs = [(h[0], None if h[1] is None else base64.b64decode(h[1]))
                    for h in (rec[3] if len(rec) > 3 and rec[3] else [])]
            futures.append(prod.send(
                event["topic"],
                key=None if rec[0] is None else base64.b64decode(rec[0]),
                value=None if rec[1] is None else base64.b64decode(rec[1]),
                partition=(rec[2] if len(rec) > 2 else None),
                headers=hdrs or None))
        try:
            prod.flush(timeout=90)
        except Exception as exc:
            out["flush_error"] = "%s: %s" % (type(exc).__name__, exc)
        meta, errors = [], []
        for i, f in enumerate(futures):
            try:
                m = f.get(timeout=60)
                meta.append({"i": i, "partition": m.partition, "offset": m.offset,
                             "timestamp": m.timestamp})
            except Exception as exc:
                # A per-record failure is a RETURN VALUE, never a raise: an exception escaping the
                # op would lose the Kafka error name.
                errors.append(dict(_err(exc), i=i))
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


def _group_offsets(event, budget_s):
    """The offsets the GROUP COORDINATOR has recorded for a group, read over the admin protocol.

    kafka-python 3.0.10 names these list_group_offsets / describe_groups; the
    list_consumer_group_offsets / describe_consumer_groups spellings every 2.x example uses DO NOT
    EXIST on this client and raise AttributeError at call time.
    """
    from kafka.admin import KafkaAdminClient
    out = {"ok": False, "stage": "connect"}
    admin, out["connect_attempts"] = _retry(lambda: KafkaAdminClient(**_conn(event)), budget_s)
    try:
        out["stage"] = "list_groups"
        group = event["group_id"]
        try:
            out["all_groups"] = sorted(str(g.get("group_id") or g.get("group"))
                                       for g in (admin.list_groups() or []))
        except Exception as exc:
            out["list_groups_error"] = "%s: %s" % (type(exc).__name__, exc)
        out["stage"] = "list_group_offsets"
        got = admin.list_group_offsets(group)
        out["offsets"] = {"%s:%d" % (tp.topic, tp.partition): md.offset
                          for tp, md in (got.get(group) or {}).items()}
        out["stage"] = "describe_groups"
        try:
            desc = admin.describe_groups([group])
            # `group_state` and `protocol_data`, NOT `state`/`protocol`: kafka-python 3.0.10
            # passes DescribeGroupsResponse straight through `to_dict()`, so the short names read
            # None on a perfectly healthy group: "state": null for a Stable group with a live
            # member.
            out["groups"] = {g: {"state": (d or {}).get("group_state"),
                                 "members": len((d or {}).get("members") or []),
                                 "protocol": (d or {}).get("protocol_data"),
                                 "protocol_type": (d or {}).get("protocol_type")}
                             for g, d in (desc or {}).items()}
        except Exception as exc:
            out["describe_groups_error"] = "%s: %s" % (type(exc).__name__, exc)
        out["ok"] = True
        out["stage"] = None
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
    finally:
        try:
            admin.close()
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
        fn = {"admin": _admin, "read": _read, "produce": _produce,
              "group_offsets": _group_offsets}.get(op)
        if fn is None:
            return {"ok": False, "stage": "dispatch", "error": "unknown op %r" % (op,)}
        return fn(event, budget)
    except Exception as exc:
        return {"ok": False, "stage": "handler", "type": type(exc).__name__,
                "error": "%s: %s" % (type(exc).__name__, exc),
                "traceback": traceback.format_exc()[-1500:]}
'''


def _dp_fail(msg: str) -> AssertionError:
    """A failure of the brokers' native data plane. Returned rather than raised so a call site
    keeps its `from exc` chaining."""
    return AssertionError(f"{DATAPLANE_MARKER}: {msg}")


def _code_of(exc: ClientError) -> str:
    """The error code with its modelled Exception/Fault suffix stripped. Compare against the BASE
    form: `NotFoundException` arrives here as `NotFound`."""
    code = exc.response.get("Error", {}).get("Code") or ""
    for suffix in ("Exception", "Fault"):
        if code.endswith(suffix) and len(code) > len(suffix):
            return code[: -len(suffix)]
    return code


def _msg_of(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Message") or str(exc)


def _paginate(client, op: str, key: str, **kwargs):
    """Every page of `op`, flattened on `key`: a single un-paginated Describe can miss our own
    resource behind unrelated ones in the same account."""
    try:
        pager = client.get_paginator(op)
    except Exception:  # noqa: BLE001 — no paginator modeled; fall back to one call
        return getattr(client, op)(**kwargs).get(key, [])
    out = []
    for page in pager.paginate(**kwargs):
        out.extend(page.get(key, []))
    return out


def _poll(probe, predicate, *, timeout_s: float, interval_s: float):
    """Poll `probe` until `predicate`. Returns the last observation, or None on timeout. Returns
    rather than raises so the caller decides the verdict, which differs by target for every wait
    in this check (see _never_ready)."""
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
    admitting, on ``ports``, only the in-VPC runner and itself: the event source mapping's pollers
    run in the cluster's security group."""
    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-kdp-sg-"),
        Description="sim2real msk data plane, in-VPC runner and own pollers only",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MANAGED_TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[
        *(ctx.private_ingress(port) for port in ports),
        *({"IpProtocol": "tcp", "FromPort": port, "ToPort": port,
           "UserIdGroupPairs": [{"GroupId": sg_id, "Description": "event source mapping pollers"}]}
          for port in ports),
    ])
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


_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

#: The kafka-cluster actions MSK's IAM authorizer consults for this check's data plane.
_MSK_ACTIONS = [
    "kafka-cluster:Connect",
    "kafka-cluster:DescribeCluster",
    "kafka-cluster:DescribeClusterDynamicConfiguration",
    "kafka-cluster:CreateTopic",
    "kafka-cluster:DeleteTopic",
    "kafka-cluster:DescribeTopic",
    "kafka-cluster:AlterTopic",
    "kafka-cluster:DescribeTopicDynamicConfiguration",
    "kafka-cluster:AlterTopicDynamicConfiguration",
    "kafka-cluster:WriteData",
    "kafka-cluster:ReadData",
    "kafka-cluster:DescribeGroup",
    "kafka-cluster:AlterGroup",
    "kafka-cluster:DeleteGroup",
]


def _delete_role(iam, name: str) -> None:
    try:
        for p in _paginate(
            iam, "list_attached_role_policies", "AttachedPolicies", RoleName=name
        ):
            iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
        for pn in _paginate(iam, "list_role_policies", "PolicyNames", RoleName=name):
            iam.delete_role_policy(RoleName=name, PolicyName=pn)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if _code_of(exc) != "NoSuchEntity":
            raise


def _make_zip(handler_src: str) -> bytes:
    """The deployment package: the handler alone, as index.py."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", handler_src)
    return buf.getvalue()


def _lambda_client(ctx):
    """A Lambda client for the sink function and the mapping's create, with botocore retries off:
    a retried create is not idempotent."""
    return ctx.client(
        "lambda",
        config=BotoConfig(
            read_timeout=_FN_TIMEOUT_S + 60,
            connect_timeout=20,
            retries={"max_attempts": 0},
        ),
    )


_ROLE_NOT_READY = (
    "cannot be assumed",
    "does not have permissions",
    "CreateNetworkInterface",
)


def _deploy(ctx, lam, role_arn: str, handler_src: str, *, prefix=None, env=None, memory=512) -> str:
    """CreateFunction, retried through IAM propagation (a seconds-old role is rejected
    synchronously), then wait Active."""
    name = ctx.unique_name(prefix or "sim2real-behav-kdp-fn-")
    kwargs = dict(FunctionName=name, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                  Code={"ZipFile": _make_zip(handler_src)}, MemorySize=memory,
                  Timeout=_FN_TIMEOUT_S, Tags={t["Key"]: t["Value"] for t in _MANAGED_TAGS})
    if env:
        kwargs["Environment"] = {"Variables": env}
    deadline = time.monotonic() + 180
    while True:
        try:
            lam.create_function(**kwargs)
            break
        except ClientError as exc:
            msg = _msg_of(exc)
            transient = _code_of(exc) == "InvalidParameterValue" and any(s in msg for s in _ROLE_NOT_READY)
            if not transient or time.monotonic() >= deadline:
                raise AssertionError(
                    f"CreateFunction for {name!r} was rejected: {_code_of(exc)}: {msg}") from exc
            time.sleep(5)
    ctx.on_cleanup(lambda: _delete_fn(ctx, name))
    last = _poll(lambda: lam.get_function_configuration(FunctionName=name),
                 lambda c: c.get("State") in ("Active", "Failed"), timeout_s=300, interval_s=5)
    if last is None:
        raise AssertionError(f"{name} did not reach State=Active within the bounded wait")
    if last["State"] != "Active":
        raise AssertionError(f"{name} entered State={last['State']!r}: {last.get('StateReason')!r}")
    return name


def _delete_fn(ctx, name: str) -> None:
    """Delete the function and, by name, the log group its first invocation created; a resource
    already gone is the one tolerated error, and both deletes run before the first failure raises."""
    failed = []
    for fn in (
        lambda: _esm_client(ctx).delete_function(FunctionName=name),
        lambda: ctx.client("logs").delete_log_group(logGroupName=f"/aws/lambda/{name}"),
    ):
        try:
            fn()
        except ClientError as exc:
            if _code_of(exc) not in _GONE_CODES:
                failed.append(exc)
    if failed:
        raise failed[0]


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
    """An MSK Serverless cluster with SASL/IAM, its delete registered before anything else.
    Serverless reaches ACTIVE in ~150 s where provisioned takes 15-30 minutes, and is IAM-only."""
    name = ctx.unique_name("sim2real-behav-kdp-")
    arn = msk.create_cluster_v2(
        ClusterName=name,
        Serverless={
            "VpcConfigs": [
                {"SubnetIds": net["subnet_ids"], "SecurityGroupIds": [net["sg_id"]]}
            ],
            "ClientAuthentication": {"Sasl": {"Iam": {"Enabled": True}}},
        },
        Tags={t["Key"]: t["Value"] for t in _MANAGED_TAGS},
    )["ClusterArn"]
    # Registered IMMEDIATELY, before the ACTIVE poll: this is the only expensive thing the check
    # creates (~$450/month if stranded) and a poll that times out or an assert that fires must not
    # strand it. The VERIFIED teardown is inline at the end of run(); this is the failure-path net.
    ctx.on_cleanup(lambda: _delete_cluster(msk, arn))
    return arn


_CLUSTER_GONE = ("NotFound", "ResourceNotFound")


def _cluster_state(msk, arn: str) -> str:
    try:
        return msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
    except ClientError as exc:
        return "GONE" if _code_of(exc) in _CLUSTER_GONE else f"UNKNOWN:{_code_of(exc)}"


def _delete_cluster(msk, arn: str, *, timeout_s: float = 600.0) -> str:
    """DeleteCluster, then poll until the API says it is gone; raises when it is still listed.
    Called inline under run()'s budget; the on_cleanup registration is the failure-path net."""
    try:
        msk.delete_cluster(ClusterArn=arn)
    except ClientError as exc:
        if _code_of(exc) not in _CLUSTER_GONE:
            raise
        return "GONE"
    last = _poll(
        lambda: _cluster_state(msk, arn),
        lambda s: s == "GONE",
        timeout_s=timeout_s,
        interval_s=15,
    )
    if last is None:
        raise AssertionError(
            f"MSK cluster {arn} was still listed {timeout_s:.0f}s after DeleteCluster "
            f"(state {_cluster_state(msk, arn)!r})"
        )
    return last


def _routed(ctx, bootstrap: str, port: int | None = None) -> str:
    """The bootstrap string with each broker routed through ctx.endpoint_host, at ``port`` when
    given; the in-VPC probe connects only to what this returns."""
    pairs = (b.rpartition(":")[::2] for b in bootstrap.split(","))
    return ",".join("%s:%d" % ctx.endpoint_host(h, port or int(p)) for h, p in pairs)


def _bootstrap(ctx, msk, arn: str) -> str:
    """The SASL/IAM bootstrap string, polled: GetBootstrapBrokers can answer before the endpoint
    is published even on a cluster that already reports ACTIVE."""
    resp = _poll(
        lambda: msk.get_bootstrap_brokers(ClusterArn=arn),
        lambda r: bool(r.get("BootstrapBrokerStringSaslIam")),
        timeout_s=180,
        interval_s=10,
    )
    if resp is None:
        offered = sorted(
            k
            for k in msk.get_bootstrap_brokers(ClusterArn=arn)
            if k.startswith("Bootstrap")
        )
        raise _dp_fail(
            f"{arn} is ACTIVE but never published a BootstrapBrokerStringSaslIam; the keys it "
            f"offered were {offered!r}"
        )
    return resp["BootstrapBrokerStringSaslIam"]


def _await_data_plane(ctx, bootstrap: str) -> dict:
    """Poll until the bootstrap endpoint accepts TCP and then serves the Kafka admin protocol.

    An MSK endpoint accepts connections minutes after the cluster reports ACTIVE; the poll runs on
    this check's deadline, and an endpoint that never accepts fails the check."""
    deadline = time.monotonic() + 900
    t0 = time.monotonic()
    tcp = {}
    while time.monotonic() < deadline:
        tcp = _invoke(
            ctx, {"op": "tcp_ready", "bootstrap": bootstrap, "timeout_s": 10}
        )
        if tcp.get("connected"):
            print(
                f"[check] endpoint accepted TCP at t+{time.monotonic() - t0:.0f}s after ACTIVE: "
                f"{tcp.get('target')!r} peer={tcp.get('peer')!r} "
                f"tls={tcp.get('tls_version')!r}"
            )
            break
        time.sleep(2)
    else:
        raise _dp_fail(
            f"{bootstrap} was advertised by an ACTIVE cluster but never accepted a TCP connection "
            f"in {time.monotonic() - t0:.0f}s from the in-VPC runner, which the cluster\'s security "
            f"group admits on tcp/{_IAM_PORT}. Last: {tcp!r}"
        )
    last = {}
    while time.monotonic() < deadline:
        last = _invoke(
            ctx, {
                "op": "kafka_ready",
                "bootstrap": bootstrap,
                "security_protocol": "SASL_SSL",
                "sasl_mechanism": "AWS_MSK_IAM",
            },
        )
        if last.get("serving"):
            print(
                f"[check] broker served the Kafka admin protocol at "
                f"t+{time.monotonic() - t0:.0f}s after ACTIVE "
                f"(metadata listed {last.get('n_topics')!r} topics)"
            )
            return dict(tcp, **{"kafka_ready": last})
        time.sleep(2)
    raise _dp_fail(
        f"{bootstrap} accepted TCP but never served a Kafka metadata request over SASL/IAM within "
        f"{time.monotonic() - t0:.0f}s of the cluster reporting ACTIVE, from inside its own VPC. "
        f"A socket that accepts and a broker that answers are different things and this is the "
        f"second. Last attempt: {last!r}"
    )


def _bring_up(ctx):
    """Create the cluster in the run's private network and wait until its endpoint serves Kafka."""
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    msk = ctx.client("kafka")
    lam = _lambda_client(ctx)
    net = _network(ctx, ec2)
    account = ctx.client("sts").get_caller_identity()["Account"]

    cluster_arn = _create_serverless_cluster(ctx, msk, net)
    desc = _poll(
        lambda: msk.describe_cluster_v2(ClusterArn=cluster_arn)["ClusterInfo"],
        lambda d: d["State"] in ("ACTIVE", "FAILED"),
        timeout_s=900,
        interval_s=15,
    )
    if desc is None:
        raise AssertionError(
            f"{cluster_arn} never left CREATING within the bounded wait; last state was "
            f"{_cluster_state(msk, cluster_arn)!r}",
        )
    assert desc["State"] == "ACTIVE", (
        f"cluster is {desc['State']!r}: {desc.get('StateInfo')!r}"
    )

    bootstrap = _bootstrap(ctx, msk, cluster_arn)
    assert bootstrap and all(e.rpartition(":")[2].isdigit() for e in bootstrap.split(",")), (
        f"BootstrapBrokerStringSaslIam was {bootstrap!r}, which is not a list of host:port "
        f"brokers, so no IAM-authenticated client can connect")

    bootstrap = _routed(ctx, bootstrap)
    ready = _await_data_plane(ctx, bootstrap)
    # The listener speaks TLS; the broker's identity is not verified. The barrier's Kafka metadata
    # fetch is what proves a broker answers.
    assert ready.get("tls_version"), (
        f"the endpoint that accepted the connection did not complete a TLS handshake "
        f"(error {ready.get('tls_error')!r})"
    )
    return {
        "lam": lam,
        "msk": msk,
        "iam": iam,
        "ec2": ec2,
        "net": net,
        "cluster_arn": cluster_arn,
        "bootstrap": bootstrap,
        "account": account,
    }


def _run_all(steps) -> None:
    """Run every step even when an earlier one raises; a failure propagates after the rest ran."""
    if steps:
        try:
            steps[0]()
        finally:
            _run_all(steps[1:])


def _teardown(ctx, up: dict, extra=()) -> None:
    """Verified inline teardown, LIFO, children before parents; every step runs and any failure
    raises."""
    _run_all([fn for _label, fn in extra] + [
        lambda: _delete_cluster(up["msk"], up["cluster_arn"]),
    ])


def _create_topic(ctx, base, *, partitions=1, topic_configs=None):
    """Create the topic through the native AdminClient and assert the broker really lists it."""
    admin = _invoke(
        ctx, dict(base, op="admin", partitions=partitions, topic_configs=topic_configs),
    )
    if not admin.get("ok"):
        raise _dp_fail(
            f"the AdminClient could not create {base['topic']!r} over SASL/IAM on "
            f"{base['bootstrap']!r} (stage {admin.get('stage')!r}): {admin.get('error')!r}; "
            f"connect attempts {admin.get('connect_attempts')!r}"
        )
    assert base["topic"] in admin["topics"], (
        f"CreateTopics reported success but the broker lists "
        f"{sorted(admin['topics'])[:10]!r}, which does not include {base['topic']!r}"
    )
    return admin


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _unb64(s):
    return None if s is None else base64.b64decode(s)


def _values(records) -> list[bytes]:
    return [_unb64(r["value"]) for r in records]


def _coords(records) -> list[tuple]:
    return [(r["partition"], r["offset"]) for r in records]


# ===== the ESM sink: a SECOND function, and the observation channel ============================
#
# The sink writes every record it is handed into DynamoDB rather than logging it: a log-based
# observation cannot tell "nothing was delivered" from "the log group did not exist yet". An item
# keyed by (partition, offset) is idempotent under at-least-once delivery, so the item count
# measures DISTINCT coordinates delivered per topic.
#
# The sink is deliberately NOT in the VPC. For an Amazon MSK event source the Lambda service's own
# poller creates the ENIs in the cluster's subnets using the FUNCTION'S execution role, so the
# function itself needs no VpcConfig — and if it had one it could not reach DynamoDB at all without
# a NAT gateway (~$32/month) or a VPC endpoint.

_SINK_SRC = r'''"""ESM sink: write every MSK record the poller delivers into DynamoDB, verbatim."""
import json, os
import boto3

_DDB = boto3.client("dynamodb")
_TABLE = os.environ["TABLE"]


def handler(event, context):
    n = 0
    for tp, records in (event.get("records") or {}).items():
        for r in records:
            n += 1
            item = {
                "pk": {"S": "%s#%s#%s" % (r.get("topic"), r.get("partition"), r.get("offset"))},
                "tp": {"S": str(tp)},
                "topic": {"S": str(r.get("topic"))},
                "partition": {"N": str(r.get("partition"))},
                "offset": {"N": str(r.get("offset"))},
                "timestamp": {"N": str(r.get("timestamp"))},
                "timestamp_type": {"S": str(r.get("timestampType"))},
                # `value` and `key` arrive base64-encoded from the poller and are stored EXACTLY as
                # received: decoding here would hide a poller that mangled them.
                "value_b64": {"S": str(r.get("value"))},
                "key_b64": {"S": "NULL" if r.get("key") is None else str(r.get("key"))},
                "headers_json": {"S": json.dumps(r.get("headers") or [])},
                "event_source_arn": {"S": str(event.get("eventSourceArn"))},
                "event_source": {"S": str(event.get("eventSource"))},
            }
            _DDB.put_item(TableName=_TABLE, Item=item)
    return {"stored": n}
'''

_SINK_MANAGED_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaMSKExecutionRole"

#: The not-found codes a teardown may tolerate on its delete path; never used in an assert.
_GONE_CODES = frozenset({"ResourceNotFound", "NotFound"})


def _sink_table(ctx, ddb) -> str:
    """An on-demand DynamoDB table, keyed by the record coordinate. Pennies at this volume."""
    name = ctx.unique_name("sim2real-behav-kdp-sink-")
    ddb.create_table(
        TableName=name,
        BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_table(ddb, name))
    last = _poll(
        lambda: ddb.describe_table(TableName=name)["Table"]["TableStatus"],
        lambda s: s == "ACTIVE",
        timeout_s=300,
        interval_s=5,
    )
    if last != "ACTIVE":
        raise AssertionError(
            f"the sink table {name} is {last!r}, not ACTIVE, so nothing the event "
            f"source delivers could be recorded",
        )
    return name


def _delete_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if _code_of(exc) not in _GONE_CODES:
            raise


def _sink_role(ctx, iam, table_name: str, account: str) -> tuple[str, str]:
    """The sink's execution role. AWSLambdaMSKExecutionRole grants the poller's network and logs
    actions but no `kafka-cluster:*` action, which MSK Serverless IAM access control requires for
    the poller's handshake and group membership, so those are added scoped to this account."""
    name = ctx.unique_name("sim2real-behav-kdp-sinkrole-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Description="sim2real kafka ESM sink",
        Tags=_MANAGED_TAGS,
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    iam.attach_role_policy(RoleName=name, PolicyArn=_SINK_MANAGED_POLICY)
    iam.put_role_policy(
        RoleName=name,
        PolicyName="sink-poller",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "kafka-cluster:Connect",
                            "kafka-cluster:DescribeCluster",
                            "kafka-cluster:DescribeClusterDynamicConfiguration",
                            "kafka-cluster:DescribeTopic",
                            "kafka-cluster:DescribeTopicDynamicConfiguration",
                            "kafka-cluster:ReadData",
                            "kafka-cluster:DescribeGroup",
                            "kafka-cluster:AlterGroup",
                        ],
                        "Resource": f"arn:aws:kafka:{ctx.region}:{account}:*",
                    },
                    {
                        "Effect": "Allow",
                        "Action": ["dynamodb:PutItem"],
                        "Resource": f"arn:aws:dynamodb:{ctx.region}:{account}:table/{table_name}",
                    },
                ],
            }
        ),
    )
    # No IAM propagation API to poll, so correctness comes from the bounded CreateFunction retry
    # in _deploy, not from waiting here.
    return name, arn


def _esm_client(ctx):
    """A second Lambda client for the event-source-mapping control plane, with retries: mapping
    Get/Update/Delete are safe to retry and do hit ConnectionClosedError."""
    return ctx.client(
        "lambda",
        config=BotoConfig(
            read_timeout=60,
            connect_timeout=20,
            retries={"mode": "standard", "max_attempts": 5},
        ),
    )


def _sink_diagnostics(ctx, sink_fn: str) -> str:
    """The sink's last few log lines, a diagnostic only: it tells apart a poller that never fetched,
    one that could not invoke, and a sink that threw. Computed before the assert that reports it."""
    try:
        logs = ctx.client("logs")
        events = logs.filter_log_events(
            logGroupName=f"/aws/lambda/{sink_fn}", limit=25
        ).get("events", [])
        return (
            " | ".join(e.get("message", "").strip()[:300] for e in events[-8:])
            or "(no events)"
        )
    except Exception as exc:  # noqa: BLE001 - a diagnostic must never become the failure
        return f"(sink log unavailable: {type(exc).__name__}: {exc})"


def _create_esm(
    ctx, lam, cluster_arn: str, sink_fn: str, topic: str, group_id: str
) -> str:
    """CreateEventSourceMapping on the MSK cluster, then poll to Enabled. Returns the UUID."""
    uuid = lam.create_event_source_mapping(
        EventSourceArn=cluster_arn,
        # Provisioned mode: Lambda connects these pollers itself, so no Lambda/STS interface endpoint
        # is needed (https://docs.aws.amazon.com/lambda/latest/dg/with-msk-cluster-network.html).
        ProvisionedPollerConfig={"MinimumPollers": 1, "MaximumPollers": 1},
        FunctionName=sink_fn,
        Topics=[topic],
        StartingPosition="TRIM_HORIZON",
        BatchSize=_ESM_BATCH,
        # A caller-chosen consumer group id, so the ESM's own group can be named in DescribeGroups
        # and its committed offsets read over the native admin protocol. Without it the poller
        # mints a group id the check could not address.
        AmazonManagedKafkaEventSourceConfig={"ConsumerGroupId": group_id},
    )["UUID"]
    # Deleted through the retrying client: `lam` is the no-retry one the create needs.
    ctx.on_cleanup(lambda: _delete_esm(_esm_client(ctx), uuid))
    return uuid


def _esm_state(lam, uuid: str) -> dict:
    """The mapping's state plus every field that says WHY: `StateTransitionReason` is where Lambda
    reports a poller that cannot reach the Lambda or STS API (`PROBLEM: Connection error. ...`)."""
    try:
        got = lam.get_event_source_mapping(UUID=uuid)
        return {
            k: got[k]
            for k in (
                "State",
                "StateTransitionReason",
                "LastProcessingResult",
                "LastModified",
                "BatchSize",
                "Topics",
                "AmazonManagedKafkaEventSourceConfig",
            )
            if k in got
        }
    except ClientError as exc:
        if _code_of(exc) in ("ResourceNotFound", "NotFound"):
            return {"State": "GONE"}
        raise


def _await_esm(ctx, lam, uuid: str, want: str) -> dict:
    """Poll the mapping to a terminal state (`Enabled`, `Disabled`, `Problem`) and FAIL if it stays
    transitional, which usually means a role the poller cannot use."""
    last = _poll(
        lambda: _esm_state(lam, uuid),
        lambda s: s.get("State") in (want, "Problem", "GONE"),
        timeout_s=600,
        interval_s=10,
    )
    if last is None or last.get("State") != want:
        raise AssertionError(
            f"the event source mapping {uuid} is {(last or _esm_state(lam, uuid))!r} and never "
            f"reached {want!r}",
        )
    return last


def _delete_esm(lam, uuid: str) -> str:
    """Delete the mapping and poll until the API says it is gone; an ESM outlives its function."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if _code_of(exc) not in _GONE_CODES:
            raise
        return "GONE"
    last = _poll(
        lambda: _esm_state(lam, uuid),
        lambda s: s.get("State") == "GONE",
        timeout_s=300,
        interval_s=10,
    )
    state = (last or _esm_state(lam, uuid)).get("State")
    if state != "GONE":
        raise AssertionError(
            f"event source mapping {uuid} did not reach GONE within the bounded wait after "
            f"delete; last state {state!r}"
        )
    return state


def _await_group_offsets(
    ctx, base: dict, group_id: str, want: int, timeout_s: float
) -> dict:
    """Poll the coordinator until the poller's committed offsets SUM to `want`. Commits land per
    partition, so a single read can see one partition committed and the others not yet."""
    last = {}
    deadline = time.monotonic() + timeout_s
    while True:
        got = _invoke(ctx, dict(base, op="group_offsets", group_id=group_id))
        last = got
        if (
            got.get("ok")
            and sum(v for v in (got.get("offsets") or {}).values()) >= want
        ):
            return got
        if time.monotonic() >= deadline:
            return last
        time.sleep(2)


def _await_group_members(
    ctx, base: dict, group_id: str, want: int, timeout_s: float
) -> dict:
    """Poll DescribeGroups until the group has exactly `want` members. Bounded; returns the last
    observation so the caller asserts on it rather than on a timeout."""
    last = {}
    deadline = time.monotonic() + timeout_s
    while True:
        got = _invoke(ctx, dict(base, op="group_offsets", group_id=group_id))
        last = got
        n = ((got.get("groups") or {}).get(group_id) or {}).get("members")
        if got.get("ok") and n == want:
            return got
        if time.monotonic() >= deadline:
            return last
        time.sleep(2)


def _scan_sink(ddb, table: str, topic: str) -> dict:
    """Every item the sink stored for `topic`, keyed by (partition, offset), paginated: a single
    Scan page is not a guarantee of completeness."""
    items, kwargs = {}, {"TableName": table, "ConsistentRead": True}
    while True:
        page = ddb.scan(**kwargs)
        for it in page.get("Items", []):
            if it["topic"]["S"] != topic:
                continue
            items[(int(it["partition"]["N"]), int(it["offset"]["N"]))] = it
        if not page.get("LastEvaluatedKey"):
            return items
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def _await_items(ctx, ddb, table: str, topic: str, want: int, *, timeout_s: float) -> dict:
    """Poll the sink table until it holds `want` distinct coordinates of `topic`, or the deadline
    passes."""
    left = ctx.time_left()
    deadline = time.monotonic() + (timeout_s if left is None else min(timeout_s, left))
    items = {}
    while True:
        items = _scan_sink(ddb, table, topic)
        if len(items) >= want:
            return items
        if time.monotonic() >= deadline:
            return items
        time.sleep(2)


def _hdrs_of(item) -> list:
    """The headers the poller encoded, decoded to (name, bytes) pairs. The ESM renders header values
    as JSON arrays of SIGNED bytes (Java `byte`), so 0xff arrives as -1; `& 0xFF` converts it."""
    out = []
    for h in json.loads(item["headers_json"]["S"]):
        for k, v in h.items():
            out.append((k, None if v is None else bytes((int(x) & 0xFF) for x in v)))
    return out


_PARTITIONS = 3
_N_FIRST = 30
_N_SECOND = 10
_ESM_BATCH = 10


@tags(
    "axis:negative-delivery",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "dp:native", "net:private",
    "plane:data",
)
def run(ctx) -> None:
    """A disabled MSK event source mapping delivers nothing and freezes its group's committed
    offsets while records keep landing; re-enabled, it delivers exactly the missed records, byte for
    byte as produced, and a native consumer in another group still reads them all."""
    up = None
    extra = []
    try:
        up = _bring_up(ctx)
        lam, iam = up["lam"], up["iam"]
        ddb = ctx.client("dynamodb")
        esm = _esm_client(ctx)
        topic = ctx.unique_name("sim2real-behav-kdp-esm-")
        esm_group = ctx.unique_name("sim2real-behav-kdp-esmcg-")
        base = {
            "bootstrap": up["bootstrap"],
            "security_protocol": "SASL_SSL",
            "sasl_mechanism": "AWS_MSK_IAM",
        }
        _create_topic(ctx, dict(base, topic=topic), partitions=_PARTITIONS)
        # The twin mapping's topic: an enabled mapping on it is the positive control for the
        # disabled one's silence.
        twin_topic = ctx.unique_name("sim2real-behav-kdp-esmtw-")
        twin_group = ctx.unique_name("sim2real-behav-kdp-esmtwcg-")
        _create_topic(ctx, dict(base, topic=twin_topic), partitions=1)

        table = _sink_table(ctx, ddb)
        extra.append((f"dynamodb table {table}", lambda: _delete_table(ddb, table)))
        sink_role_name, sink_role_arn = _sink_role(ctx, iam, table, up["account"])
        sink = _deploy(
            ctx,
            lam,
            sink_role_arn,
            _SINK_SRC,
            prefix="sim2real-behav-kdp-sinkfn-",
            env={"TABLE": table},
            memory=256,
        )
        extra.append((f"lambda {sink}", lambda: _delete_fn(ctx, sink)))
        extra.append(
            (f"iam role {sink_role_name}", lambda: _delete_role(iam, sink_role_name))
        )

        uuid = _create_esm(ctx, esm, up["cluster_arn"], sink, topic, esm_group)
        extra.insert(
            0, (f"event source mapping {uuid}", lambda: _delete_esm(esm, uuid))
        )
        enabled = _await_esm(ctx, esm, uuid, "Enabled")
        print(f"[check] event source mapping {uuid} reached {enabled!r}")

        def _records(start, count):
            """`count` records, keyed, round-robined across the partitions explicitly, each with two
            binary headers — one repeated key and one carrying NUL and 0xff."""
            out, want = [], {}
            for i in range(start, start + count):
                p = i % _PARTITIONS
                key = b"sim2real-key-%03d" % i
                val = b"sim2real-esm-%03d-\x00\xff-binary" % i
                hdrs = [
                    ["trace", _b64(b"tr-%03d-\x00\xff" % i)],
                    ["trace", _b64(b"dup-%03d" % i)],
                ]
                out.append([_b64(key), _b64(val), p, hdrs])
                want[i] = (
                    key,
                    val,
                    [("trace", b"tr-%03d-\x00\xff" % i), ("trace", b"dup-%03d" % i)],
                )
            return out, want

        first_recs, first_want = _records(0, _N_FIRST)
        t_produce = time.monotonic()
        prod = _invoke(
            ctx, dict(base, op="produce", topic=topic, records=first_recs)
        )
        if not prod.get("ok"):
            raise _dp_fail(
                f"producing {_N_FIRST} records to {topic!r} failed (stage {prod.get('stage')!r}): "
                f"errors={prod.get('errors')!r} flush={prod.get('flush_error')!r}"
            )
        first_acked = {
            (m["partition"], m["offset"]): i for i, m in enumerate(prod["metadata"])
        }
        assert len(first_acked) == _N_FIRST, (
            f"the broker acked {len(first_acked)!r} DISTINCT coordinates for {_N_FIRST} records: "
            f"{sorted(first_acked)!r}"
        )

        # A bounded poll on an observable condition, never a sleep: the number it takes is reported
        # so the next assertion's window can be justified against it.
        items = _await_items(ctx, ddb, table, topic, _N_FIRST, timeout_s=600.0)
        delivery_s = time.monotonic() - t_produce
        # Both diagnostics are computed before the assert, never inside its message: a failing
        # network call there would replace the assertion with its own exception.
        esm_now = _esm_state(esm, uuid)
        sink_log = "n/a" if len(items) == _N_FIRST else _sink_diagnostics(ctx, sink)
        assert len(items) == _N_FIRST, (
            f"the event source mapping is {esm_now!r} and the sink table holds {len(items)!r} of "
            f"{_N_FIRST} records after {delivery_s:.0f}s. A mapping that reports Enabled and never "
            f"polls the broker delivers nothing. Coordinates that did arrive: {sorted(items)!r}. "
            f"Sink log tail: {sink_log}"
        )
        print(
            f"[check] {_N_FIRST} records reached the sink {delivery_s:.0f}s after the produce"
        )

        # ---- coordinate-exact, byte-exact delivery through the poller's own encoding ----
        assert set(items) == set(first_acked), (
            f"the sink recorded coordinates {sorted(set(items) - set(first_acked))!r} that the "
            f"producer was never acked, and missed {sorted(set(first_acked) - set(items))!r}. A "
            f"poller with its own record store rather than a real fetch cannot match the "
            f"broker-assigned coordinates"
        )
        for coord, idx in sorted(first_acked.items()):
            it = items[coord]
            key, val, hdrs = first_want[idx]
            assert _unb64(it["value_b64"]["S"]) == val, (
                f"the sink stored value {_unb64(it['value_b64']['S'])!r} at {coord!r}; the producer "
                f"was acked {val!r} for that coordinate"
            )
            assert _unb64(it["key_b64"]["S"]) == key, (
                f"the sink stored key {_unb64(it['key_b64']['S'])!r} at {coord!r}, produced {key!r}"
            )
            assert it["topic"]["S"] == topic, (
                f"the event named topic {it['topic']['S']!r} for a record on {topic!r}"
            )
            assert (
                int(it["partition"]["N"]) == coord[0]
                and int(it["offset"]["N"]) == coord[1]
            ), (
                f"the event's own partition/offset fields say "
                f"({it['partition']['N']}, {it['offset']['N']}) for the item keyed {coord!r}"
            )
            assert it["timestamp_type"]["S"] == "CREATE_TIME", (
                f"the record at {coord!r} arrived with timestampType "
                f"{it['timestamp_type']['S']!r}; a producer-stamped record is CREATE_TIME"
            )
            assert _hdrs_of(it) == hdrs, (
                f"the headers at {coord!r} came back {_hdrs_of(it)!r}; the producer sent {hdrs!r}. "
                f"Kafka headers are an ORDERED list that may repeat a key, so a poller that stored "
                f"them in a map loses the second 'trace' entry"
            )
            assert it["event_source"]["S"] == "aws:kafka", (
                f"the event's eventSource was {it['event_source']['S']!r}, not 'aws:kafka'"
            )
            assert it["event_source_arn"]["S"] == up["cluster_arn"], (
                f"the event's eventSourceArn was {it['event_source_arn']['S']!r}, not the cluster "
                f"{up['cluster_arn']!r} the mapping was created against"
            )

        # The poller joined a REAL consumer group on the broker, observable over the native
        # protocol from a client that is not the poller.
        go = _await_group_offsets(
            ctx, dict(base, topic=topic),
            esm_group,
            want=_N_FIRST,
            timeout_s=120.0,
        )
        assert go.get("ok"), (
            f"reading the ESM's consumer group failed: {go.get('error')!r}"
        )
        esm_before = go["offsets"]
        assert sum(esm_before.values()) == _N_FIRST, (
            f"the ESM's consumer group {esm_group!r} has committed offsets {esm_before!r}, summing "
            f"to {sum(esm_before.values())!r}; after delivering {_N_FIRST} records the poller must "
            f"have committed all of them"
        )
        assert (go.get("groups") or {}).get(esm_group, {}).get("members", 0) >= 1, (
            f"DescribeGroups reports {go.get('groups')!r} for the mapping's group; the poller is a "
            f"real member of a real group, not an internal bookkeeping entry"
        )
        # The poller's group is the ONLY group on this cluster, which is what makes the offsets read
        # above unambiguously its own: every consumer this check runs itself uses an explicit
        # assign() with no group_id, so nothing else can appear in ListGroups.
        assert go.get("all_groups") == [esm_group], (
            f"ListGroups on the cluster returned {go.get('all_groups')!r}; the event source "
            f"mapping's own consumer group must be there and must be the only one"
        )

        # The twin mapping (same sink, its own topic and group) starts now so it comes up while the
        # first mapping is being disabled.
        twin_uuid = _create_esm(ctx, esm, up["cluster_arn"], sink, twin_topic, twin_group)
        extra.insert(
            0, (f"event source mapping {twin_uuid}", lambda: _delete_esm(esm, twin_uuid))
        )

        # ---- the negative arm: ONE thing changes, and the destination goes quiet ----
        esm.update_event_source_mapping(UUID=uuid, Enabled=False)
        disabled = _await_esm(ctx, esm, uuid, "Disabled")
        print(f"[check] event source mapping disabled: {disabled!r}")
        # THE BARRIER, and the whole reason the absence below is a fact rather than a coincidence.
        # `State: Disabled` is a control-plane answer; the poller is a consumer-group member, and the
        # broker is the only thing that can say whether it is still there. Polled on that -- not
        # slept on -- and ASSERTED, because a poller that never leaves is itself the defect.
        stopped = _await_group_members(
            ctx, dict(base, topic=topic), esm_group, want=0, timeout_s=240.0
        )
        members_left = ((stopped.get("groups") or {}).get(esm_group) or {}).get(
            "members"
        )
        print(
            f"[check] after Disabled, the poller's group reports {members_left!r} members: "
            f"{stopped.get('groups')!r}"
        )
        assert members_left == 0, (
            f"the mapping reports {disabled.get('State')!r} but its consumer group {esm_group!r} "
            f"still has {members_left!r} members on the broker: {stopped.get('groups')!r}. A "
            f"disabled mapping's poller has to actually leave the group -- while it is still a "
            f"member it keeps fetching, so records produced right after State became Disabled "
            f"would be delivered anyway"
        )
        second_recs, second_want = _records(_N_FIRST, _N_SECOND)
        prod2 = _invoke(
            ctx, dict(base, op="produce", topic=topic, records=second_recs)
        )
        if not prod2.get("ok"):
            raise _dp_fail(
                f"producing the {_N_SECOND} outage-window records failed: "
                f"errors={prod2.get('errors')!r}"
            )
        second_acked = {
            (m["partition"], m["offset"]): _N_FIRST + i
            for i, m in enumerate(prod2["metadata"])
        }
        assert len(second_acked) == _N_SECOND and not (
            set(second_acked) & set(first_acked)
        ), (
            f"the outage-window produce was acked at {sorted(second_acked)!r}, which is not "
            f"{_N_SECOND} coordinates disjoint from the first batch's"
        )
        # The records exist in the log — read them back over the native protocol — so the absence at
        # the destination cannot be confused with a produce that did not land.
        readback = _invoke(
            ctx, dict(
                base,
                op="read",
                topic=topic,
                partitions=list(range(_PARTITIONS)),
                max_records=_N_FIRST + _N_SECOND,
                poll_budget_s=45,
            ),
        )
        assert readback.get("ok"), (
            f"the native read-back failed: {readback.get('error')!r}"
        )
        assert set(_coords(readback["records"])) == set(first_acked) | set(
            second_acked
        ), (
            f"a native consumer reads {len(readback['records'])!r} records from {topic!r}; all "
            f"{_N_FIRST + _N_SECOND} must be in the log whatever the disabled mapping does. Got "
            f"{sorted(set(_coords(readback['records'])))!r}"
        )
        # THE absence, by contrast: a control record produced to the twin topic AFTER the outage
        # records reaches the same sink through the enabled twin mapping, and by then the disabled
        # mapping has delivered none of the outage records.
        _await_esm(ctx, esm, twin_uuid, "Enabled")
        ctl_recs = [[_b64(b"sim2real-ctl"), _b64(b"sim2real-esm-control"), 0, []]]
        prod_ctl = _invoke(
            ctx, dict(base, op="produce", topic=twin_topic, records=ctl_recs)
        )
        if not prod_ctl.get("ok"):
            raise _dp_fail(
                f"producing the control record to {twin_topic!r} failed: "
                f"errors={prod_ctl.get('errors')!r}"
            )
        ctl_items = _await_items(ctx, ddb, table, twin_topic, 1, timeout_s=600.0)
        assert len(ctl_items) == 1, (
            f"the enabled twin mapping never delivered its control record from {twin_topic!r} "
            f"(sink holds {len(ctl_items)!r} items for it; twin mapping "
            f"{_esm_state(esm, twin_uuid)!r}), so the disabled mapping's silence proves nothing"
        )
        during = _scan_sink(ddb, table, topic)
        # Printed as well as asserted, since a long failure detail can be truncated.
        print(
            f"[check] when the twin's control landed the sink held {len(during)} items for "
            f"{topic!r} (expected {_N_FIRST}); extra={sorted(set(during) - set(first_acked))!r}; "
            f"esm={_esm_state(esm, uuid)!r}"
        )
        assert len(during) == _N_FIRST, (
            f"the sink table holds {len(during)!r} items for {topic!r} once a control record "
            f"produced after them arrived through an enabled twin mapping, though {_N_SECOND} "
            f"records were acked into the topic while its event source mapping was Disabled; it "
            f"must still hold exactly {_N_FIRST}. The coordinates that leaked through were "
            f"{sorted(set(during) - set(first_acked))!r}"
        )
        go_off = _invoke(
            ctx, dict(base, op="group_offsets", topic=topic, group_id=esm_group),
        )
        assert go_off.get("ok"), (
            f"re-reading the ESM group failed: {go_off.get('error')!r}"
        )
        assert go_off["offsets"] == esm_before, (
            f"the disabled mapping's consumer group moved from {esm_before!r} to "
            f"{go_off['offsets']!r}; a poller that is not running commits nothing"
        )

        # ---- the control: re-enabled, it delivers exactly what it missed ----
        esm.update_event_source_mapping(UUID=uuid, Enabled=True)
        _await_esm(ctx, esm, uuid, "Enabled")
        after = _await_items(ctx, ddb, table, topic, _N_FIRST + _N_SECOND, timeout_s=600.0)
        assert len(after) == _N_FIRST + _N_SECOND, (
            f"the re-enabled mapping brought the sink to {len(after)!r} items, not "
            f"{_N_FIRST + _N_SECOND}; missing {sorted((set(first_acked) | set(second_acked)) - set(after))!r}"
        )
        assert set(after) == set(first_acked) | set(second_acked), (
            f"the sink holds coordinates {sorted(set(after) - (set(first_acked) | set(second_acked)))!r} "
            f"that no produce was acked"
        )
        for coord, idx in sorted(second_acked.items()):
            key, val, hdrs = second_want[idx]
            it = after[coord]
            assert _unb64(it["value_b64"]["S"]) == val, (
                f"the outage-window record at {coord!r} arrived as "
                f"{_unb64(it['value_b64']['S'])!r}, produced {val!r}"
            )
            assert _hdrs_of(it) == hdrs, (
                f"the outage-window headers at {coord!r} arrived as {_hdrs_of(it)!r}, sent {hdrs!r}"
            )
        go2 = _await_group_offsets(
            ctx, dict(base, topic=topic),
            esm_group,
            want=_N_FIRST + _N_SECOND,
            timeout_s=120.0,
        )
        assert go2.get("ok"), (
            f"reading the ESM group after re-enable failed: {go2.get('error')!r}"
        )
        assert sum(go2["offsets"].values()) == _N_FIRST + _N_SECOND, (
            f"the re-enabled poller's committed offsets are {go2['offsets']!r}, summing to "
            f"{sum(go2['offsets'].values())!r} rather than {_N_FIRST + _N_SECOND}"
        )
        # A native consumer in a DIFFERENT group still reads all 40: the poller's commits consumed
        # the group's offsets, not the log.
        other = _invoke(
            ctx, dict(
                base,
                op="read",
                topic=topic,
                partitions=list(range(_PARTITIONS)),
                max_records=_N_FIRST + _N_SECOND,
                poll_budget_s=45,
            ),
        )
        assert other.get("ok"), (
            f"the independent native read failed: {other.get('error')!r}"
        )
        assert set(_coords(other["records"])) == set(first_acked) | set(second_acked), (
            f"an independent consumer reads {sorted(set(_coords(other['records'])))!r}; the "
            f"mapping's own offset commits must not have consumed the log"
        )
    except BaseException as subject:
        # The body's own failure is the verdict; a teardown failure is attached, never substituted.
        if up is not None:
            try:
                _teardown(ctx, up, extra)
            except Exception as td:
                subject.add_note(f"teardown also failed: {td!r}")
        raise
    else:
        _teardown(ctx, up, extra)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
