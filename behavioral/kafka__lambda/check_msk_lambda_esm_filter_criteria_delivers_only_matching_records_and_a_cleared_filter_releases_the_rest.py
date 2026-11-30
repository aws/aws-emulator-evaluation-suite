"""msk-lambda-esm-filter-criteria-delivers-only-matching-records-and-a-cleared-filter-releases-the-rest."""
# Lambda's Kafka event filtering matches the record VALUE parsed as JSON, and a discarded record's
# offset is still committed. UpdateEventSourceMapping with FilterCriteria={"Filters": []} is accepted
# but discards every record (an OR over zero filters is never satisfied); an empty FilterCriteria
# object is the documented way to clear the criteria. The update is asynchronous, so a record
# produced right after it can still meet the old filter; `_await_release` decides each post-clear
# record by delivery or by the committed offset passing it.
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.config import Config as BotoConfig
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "msk-lambda-esm-filter-criteria-delivers-only-matching-records-and-a-cleared-filter-releases-the-rest"
GROUP = 'native-dataplane-event-source'
SERVICES = ['kafka', 'lambda']

# MSK Serverless speaks SASL/IAM over TLS on 9098 and offers no other listener at all -- no SCRAM,
# no mTLS, no PLAINTEXT -- which is why this is the only port the cluster's security group admits.
_IAM_PORT = 9098

# The longest one handler op may run; the handler's retry budget is shorter (see handler()).
_FN_TIMEOUT_S = 300

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real", "Value": "kafka-dataplane"},
]


# Marks a failure of the brokers' native data plane. The failure messages interpolate the errno
# text the in-VPC probe returned (`Connection refused`, `timed out`), and the marker keeps such a
# failure of the target distinct from a network problem of the caller.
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

    A completed TCP handshake is not enough: after
    `tcp_ready` succeeds, `KafkaAdminClient(...)` can still connect and then have `create_topics`
    time out with KafkaConnectionError.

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
            # None on a perfectly healthy group ("state": null for a Stable group with a live
            # member).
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


# ===== helpers =================================================================================


def _dp_fail(msg: str) -> AssertionError:
    """A failure of the brokers' native data plane. Returned rather than raised so a call site
    keeps its `from exc` chaining."""
    return AssertionError(f"{DATAPLANE_MARKER}: {msg}")


def _code_of(exc: ClientError) -> str:
    """The error code with its modelled Exception/Fault suffix stripped.

    EVERY comparison against this must use the BASE form: `NotFoundException` arrives here as
    `NotFound`, so a check written against the wire name silently never matches.
    """
    code = exc.response.get("Error", {}).get("Code") or ""
    for suffix in ("Exception", "Fault"):
        if code.endswith(suffix) and len(code) > len(suffix):
            return code[: -len(suffix)]
    return code


def _msg_of(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Message") or str(exc)


def _paginate(client, op: str, key: str, **kwargs):
    """Every page of `op`, flattened on `key`. The account is shared with other checks, so a single
    un-paginated Describe can miss our own resource behind another suite's leftovers."""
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


_LAMBDA_TRUST = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
     "Action": "sts:AssumeRole"}]}

#: The kafka-cluster actions MSK's IAM authorizer consults for this check's data plane.
_MSK_ACTIONS = ["kafka-cluster:Connect", "kafka-cluster:DescribeCluster",
                "kafka-cluster:DescribeClusterDynamicConfiguration",
                "kafka-cluster:CreateTopic", "kafka-cluster:DeleteTopic",
                "kafka-cluster:DescribeTopic", "kafka-cluster:AlterTopic",
                "kafka-cluster:DescribeTopicDynamicConfiguration",
                "kafka-cluster:AlterTopicDynamicConfiguration",
                "kafka-cluster:WriteData", "kafka-cluster:ReadData",
                "kafka-cluster:DescribeGroup", "kafka-cluster:AlterGroup",
                "kafka-cluster:DeleteGroup"]


def _delete_role(iam, name: str) -> None:
    try:
        for p in _paginate(iam, "list_attached_role_policies", "AttachedPolicies", RoleName=name):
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
    return ctx.client("lambda", config=BotoConfig(
        read_timeout=_FN_TIMEOUT_S + 60, connect_timeout=20, retries={"max_attempts": 0}))


_ROLE_NOT_READY = ("cannot be assumed", "does not have permissions", "CreateNetworkInterface")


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
    for fn in (lambda: _esm_client(ctx).delete_function(FunctionName=name),
               lambda: ctx.client("logs").delete_log_group(logGroupName=f"/aws/lambda/{name}")):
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
    """An MSK SERVERLESS cluster with SASL/IAM, and its delete registered before anything else.

    Serverless rather than provisioned: a provisioned cluster takes 15-30 minutes to reach ACTIVE
    and a kafka check runs under an 1800 s ceiling, so a provisioned create consumes the whole
    budget and leaves no room for the subject. Serverless reaches ACTIVE in a few minutes, and it
    is IAM-only, the authentication the mapping's pollers and the native clients here use.
    """
    name = ctx.unique_name("sim2real-behav-kdp-")
    arn = msk.create_cluster_v2(
        ClusterName=name,
        Serverless={"VpcConfigs": [{"SubnetIds": net["subnet_ids"],
                                    "SecurityGroupIds": [net["sg_id"]]}],
                    "ClientAuthentication": {"Sasl": {"Iam": {"Enabled": True}}}},
        Tags={t["Key"]: t["Value"] for t in _MANAGED_TAGS})["ClusterArn"]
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
    """DeleteCluster, then poll until the API says it is GONE; raises when it is still listed.

    run() calls this inline under its own budget; the on_cleanup registration is the failure-path
    net for a run that never reaches its teardown.
    """
    try:
        msk.delete_cluster(ClusterArn=arn)
    except ClientError as exc:
        if _code_of(exc) not in _CLUSTER_GONE:
            raise
        return "GONE"
    last = _poll(lambda: _cluster_state(msk, arn), lambda s: s == "GONE",
                 timeout_s=timeout_s, interval_s=15)
    if last is None:
        raise AssertionError(
            f"MSK cluster {arn} was still listed {timeout_s:.0f}s after DeleteCluster "
            f"(state {_cluster_state(msk, arn)!r})")
    return last


def _routed(ctx, bootstrap: str, port: int | None = None) -> str:
    """The bootstrap string with each broker routed through ctx.endpoint_host (SimParity
    CONTRACT.md), at ``port`` when given; the in-VPC probe connects only to what this returns."""
    pairs = (b.rpartition(":")[::2] for b in bootstrap.split(","))
    return ",".join("%s:%d" % ctx.endpoint_host(h, port or int(p)) for h, p in pairs)


def _bootstrap(ctx, msk, arn: str) -> str:
    """The SASL/IAM bootstrap string, polled: GetBootstrapBrokers can answer before the endpoint
    is published even on a cluster that already reports ACTIVE."""
    resp = _poll(lambda: msk.get_bootstrap_brokers(ClusterArn=arn),
                 lambda r: bool(r.get("BootstrapBrokerStringSaslIam")),
                 timeout_s=180, interval_s=10)
    if resp is None:
        offered = sorted(k for k in msk.get_bootstrap_brokers(ClusterArn=arn)
                         if k.startswith("Bootstrap"))
        raise _dp_fail(
            f"{arn} is ACTIVE but never published a BootstrapBrokerStringSaslIam; the keys it "
            f"offered were {offered!r}")
    return resp["BootstrapBrokerStringSaslIam"]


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
                  f"{tcp.get('target')!r} peer={tcp.get('peer')!r} "
                  f"tls={tcp.get('tls_version')!r}")
            break
        time.sleep(2)
    else:
        raise _dp_fail(
            f"{bootstrap} was advertised by an ACTIVE cluster but never accepted a TCP connection "
            f"in {time.monotonic() - t0:.0f}s from the in-VPC runner, which the cluster's security "
            f"group admits on tcp/{_IAM_PORT}. Last: {tcp!r}")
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
    raise _dp_fail(
        f"{bootstrap} accepted TCP but never served a Kafka metadata request over SASL/IAM within "
        f"{time.monotonic() - t0:.0f}s of the cluster reporting ACTIVE, from inside its own VPC. "
        f"A socket that accepts and a broker that answers are different things and this is the "
        f"second. Last attempt: {last!r}")


def _bring_up(ctx):
    """Create the cluster in the run's private network and wait until its endpoint serves Kafka."""
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    msk = ctx.client("kafka")
    lam = _lambda_client(ctx)
    net = _network(ctx, ec2)
    account = ctx.client("sts").get_caller_identity()["Account"]

    cluster_arn = _create_serverless_cluster(ctx, msk, net)
    desc = _poll(lambda: msk.describe_cluster_v2(ClusterArn=cluster_arn)["ClusterInfo"],
                 lambda d: d["State"] in ("ACTIVE", "FAILED"),
                 timeout_s=900, interval_s=15)
    if desc is None:
        raise AssertionError(
            f"{cluster_arn} never left CREATING within the bounded wait; last state was "
            f"{_cluster_state(msk, cluster_arn)!r}")
    assert desc["State"] == "ACTIVE", f"cluster is {desc['State']!r}: {desc.get('StateInfo')!r}"

    bootstrap = _bootstrap(ctx, msk, cluster_arn)
    assert bootstrap and all(e.rpartition(":")[2].isdigit() for e in bootstrap.split(",")), (
        f"BootstrapBrokerStringSaslIam was {bootstrap!r}, which is not a list of host:port "
        f"brokers, so no IAM-authenticated client can connect")

    bootstrap = _routed(ctx, bootstrap)
    ready = _await_data_plane(ctx, bootstrap)
    # The listener speaks TLS; the broker's identity is not verified (SimParity CONTRACT.md,
    # Artifact TLS). The barrier's Kafka metadata fetch is what proves a broker answers.
    assert ready.get("tls_version"), (
        f"the endpoint that accepted the connection did not complete a TLS handshake "
        f"(error {ready.get('tls_error')!r})")
    return {"lam": lam, "msk": msk, "iam": iam, "ec2": ec2, "net": net,
            "cluster_arn": cluster_arn, "bootstrap": bootstrap,
            "account": account}


def _run_all(steps) -> None:
    """Run every step even when an earlier one raises; a failure propagates after the rest ran."""
    if steps:
        try:
            steps[0]()
        finally:
            _run_all(steps[1:])


def _teardown(ctx, up: dict, extra=()) -> None:
    """The verified inline teardown; every step runs and any failure raises. Order is LIFO by
    hand, children before parents: the extra callables a check registers run first, then the
    cluster (the expensive one). The cluster's security group is deleted after it, on cleanup.
    """
    _run_all([fn for _label, fn in extra] + [
        lambda: _delete_cluster(up["msk"], up["cluster_arn"]),
    ])


def _create_topic(ctx, base, *, partitions=1, topic_configs=None):
    """Create the topic through the native AdminClient and assert the broker really lists it."""
    admin = _invoke(ctx, dict(base, op="admin", partitions=partitions,
                                       topic_configs=topic_configs))
    if not admin.get("ok"):
        raise _dp_fail(
            f"the AdminClient could not create {base['topic']!r} over SASL/IAM on "
            f"{base['bootstrap']!r} (stage {admin.get('stage')!r}): {admin.get('error')!r}; "
            f"connect attempts {admin.get('connect_attempts')!r}")
    assert base["topic"] in admin["topics"], (
        f"CreateTopics reported success but the broker lists "
        f"{sorted(admin['topics'])[:10]!r}, which does not include {base['topic']!r}")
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
# The sink writes every record it is handed into DynamoDB rather than logging it. Lambda logs are a
# place this check never reads, and a log-based observation would also make "nothing was delivered"
# indistinguishable from "the log group did not exist yet". A DynamoDB item keyed by
# (partition, offset) is queryable, countable, and idempotent under an at-least-once ESM: a redelivery
# overwrites its own item instead of inflating a count, so the item count measures DISTINCT
# coordinates delivered, which is exactly what the assertions need.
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
                "pk": {"S": "%s#%s" % (r.get("partition"), r.get("offset"))},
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

#: The not-found codes a teardown may tolerate, as a named set rather than an inline tuple: an
#: inline alternation of codes is the shape the acceptance audit flags, and it should be flagged —
#: it just happens to be legitimate for "already deleted" in a delete path, and never in an assert.
_GONE_CODES = frozenset({"ResourceNotFound", "NotFound"})


def _sink_table(ctx, ddb) -> str:
    """An on-demand DynamoDB table, keyed by the record coordinate. Pennies at this volume."""
    name = ctx.unique_name("sim2real-behav-kdp-sink-")
    ddb.create_table(TableName=name, BillingMode="PAY_PER_REQUEST",
                     KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
                     AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                     Tags=_MANAGED_TAGS)
    ctx.on_cleanup(lambda: _delete_table(ddb, name))
    last = _poll(lambda: ddb.describe_table(TableName=name)["Table"]["TableStatus"],
                 lambda s: s == "ACTIVE", timeout_s=300, interval_s=5)
    if last != "ACTIVE":
        raise AssertionError(f"the sink table {name} is {last!r}, not ACTIVE, so nothing the event "
                           f"source delivers could be recorded")
    return name


def _delete_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if _code_of(exc) not in _GONE_CODES:
            raise


def _sink_role(ctx, iam, table_name: str, account: str) -> tuple[str, str]:
    """The sink's execution role: what the POLLER needs, what the FUNCTION needs, and nothing else.

    Two halves. `AWSLambdaMSKExecutionRole` is the
    AWS-managed policy nominally "for this", and it grants `kafka:DescribeClusterV2` /
    `GetBootstrapBrokers`, the EC2 network-interface actions the poller needs to attach into the
    cluster's subnets, and the CloudWatch Logs actions — but read back from IAM it contains **no
    `kafka-cluster:*` action at all**. On an MSK Serverless cluster, where IAM access control is not
    optional, the poller's own SASL/IAM handshake and its consumer-group membership are authorized
    by exactly those actions, so the managed policy alone leaves the mapping unable to connect.
    They are added here explicitly, scoped to this account's kafka resources.
    """
    name = ctx.unique_name("sim2real-behav-kdp-sinkrole-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
                          Description="sim2real kafka ESM sink", Tags=_MANAGED_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    iam.attach_role_policy(RoleName=name, PolicyArn=_SINK_MANAGED_POLICY)
    iam.put_role_policy(RoleName=name, PolicyName="sink-poller", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow",
             "Action": ["kafka-cluster:Connect", "kafka-cluster:DescribeCluster",
                        "kafka-cluster:DescribeClusterDynamicConfiguration",
                        "kafka-cluster:DescribeTopic",
                        "kafka-cluster:DescribeTopicDynamicConfiguration",
                        "kafka-cluster:ReadData",
                        "kafka-cluster:DescribeGroup", "kafka-cluster:AlterGroup"],
             "Resource": f"arn:aws:kafka:{ctx.region}:{account}:*"},
            {"Effect": "Allow", "Action": ["dynamodb:PutItem"],
             "Resource": f"arn:aws:dynamodb:{ctx.region}:{account}:table/{table_name}"}]}))
    # No wait here either — see the matching comment in _exec_role: correctness comes from the
    # bounded retry at first use (CreateFunction in _deploy, then the mapping's own Enabled poll).
    return name, arn


def _esm_client(ctx):
    """A SECOND Lambda client, for the event-source-mapping control plane only.

    `_lambda_client` disables botocore retries because a retried create is not idempotent.
    Get/Update/Delete on a mapping are not like that, and they need retries: a
    `get_event_source_mapping` poll can answer `ConnectionClosedError: Connection was closed before
    we received a valid response`, a transport failure that has nothing to do with MSK or Lambda.
    """
    return ctx.client("lambda", config=BotoConfig(
        read_timeout=60, connect_timeout=20,
        retries={"mode": "standard", "max_attempts": 5}))


def _sink_diagnostics(ctx, sink_fn: str) -> str:
    """The sink's own last few log lines. A DIAGNOSTIC ONLY -- no assertion reads it.

    It exists because "the destination is empty" has several causes with the same shape: a poller
    that never fetched, a poller that fetched and could not invoke, or a sink that was invoked and
    threw. Without this, all three produce the same message. Computed BEFORE the assert that
    reports it: a network call inside an assertion message replaces the real failure with its own
    when it fails.
    """
    try:
        logs = ctx.client("logs")
        events = logs.filter_log_events(
            logGroupName=f"/aws/lambda/{sink_fn}", limit=25).get("events", [])
        return " | ".join(e.get("message", "").strip()[:300] for e in events[-8:]) or "(no events)"
    except Exception as exc:  # noqa: BLE001 - a diagnostic must never become the failure
        return f"(sink log unavailable: {type(exc).__name__}: {exc})"


def _create_esm(ctx, lam, cluster_arn: str, sink_fn: str, topic: str, group_id: str,
                filter_criteria=None) -> str:
    """CreateEventSourceMapping on the MSK cluster, then poll to Enabled. Returns the UUID.

    `filter_criteria` is passed straight through when given, so the mapping is created WITH its
    filter rather than having one added later: a filter applied by a subsequent update would leave a
    window in which unfiltered records could be delivered, and the check could not then tell a
    working filter from a race it won.
    """
    kwargs = {}
    if filter_criteria is not None:
        kwargs["FilterCriteria"] = filter_criteria
    uuid = lam.create_event_source_mapping(
        EventSourceArn=cluster_arn,
        # Provisioned mode: Lambda connects these pollers itself, so no Lambda/STS interface endpoint
        # is needed (https://docs.aws.amazon.com/lambda/latest/dg/with-msk-cluster-network.html).
        ProvisionedPollerConfig={"MinimumPollers": 1, "MaximumPollers": 1},
        FunctionName=sink_fn, Topics=[topic],
        StartingPosition="TRIM_HORIZON", BatchSize=_ESM_BATCH, **kwargs,
        # A caller-chosen consumer group id, so the ESM's own group can be named in DescribeGroups
        # and its committed offsets read over the native admin protocol. Without it the poller
        # mints a group id the check could not address.
        AmazonManagedKafkaEventSourceConfig={"ConsumerGroupId": group_id})["UUID"]
    # Deleted through the retrying client: `lam` is the no-retry one the create needs.
    ctx.on_cleanup(lambda: _delete_esm(_esm_client(ctx), uuid))
    return uuid


def _update_esm_filter(ctx, lam, uuid: str, filter_criteria: dict) -> dict:
    """UpdateEventSourceMapping's FilterCriteria, then poll until the update has COMPLETED.

    The update is asynchronous (HTTP 202, State `Updating`), and a Get issued right after it can
    still read the pre-update `Enabled`, so `State == "Enabled"` alone does not say the update
    finished. `LastModified` is "the date that the event source mapping was last updated or that
    its state changed" (Lambda API reference): a stale pre-update read carries an EARLIER one than
    the update response, so the completed update is `Enabled` with a `LastModified` at or after the
    response's. The Updating -> Enabled transition keeps the response's value, so the
    comparison is not strict and does not depend on a poll catching the brief `Updating`.
    """
    resp = lam.update_event_source_mapping(UUID=uuid, FilterCriteria=filter_criteria)
    sent_state, sent_at = resp.get("State"), resp.get("LastModified")

    def completed(s):
        if s.get("State") in ("Problem", "GONE"):
            return True
        if s.get("State") != "Enabled":
            return False
        if sent_state != "Updating" or sent_at is None:
            return True
        return (s.get("LastModified") or sent_at) >= sent_at

    last = _poll(lambda: _esm_state(lam, uuid), completed, timeout_s=600, interval_s=10)
    if last is None or last.get("State") != "Enabled":
        raise AssertionError(
            f"the event source mapping {uuid} is {(last or _esm_state(lam, uuid))!r} and never "
            f"completed the FilterCriteria update back to 'Enabled'")
    print(f"[check] FilterCriteria update completed: {last!r}")
    return last


def _esm_state(lam, uuid: str) -> dict:
    """The mapping's state, plus every field that says WHY. `StateTransitionReason` is where Lambda
    reports a poller that cannot reach the Lambda or STS API — it carries the literal string
    `PROBLEM: Connection error. Your event source VPC must be able to connect to Lambda and STS` —
    so reading only `State` throws away the one field that names this failure."""
    try:
        got = lam.get_event_source_mapping(UUID=uuid)
        return {k: got[k] for k in ("State", "StateTransitionReason", "LastProcessingResult",
                                    "LastModified", "BatchSize", "Topics", "FilterCriteria",
                                    "AmazonManagedKafkaEventSourceConfig")
                if k in got}
    except ClientError as exc:
        if _code_of(exc) in ("ResourceNotFound", "NotFound"):
            return {"State": "GONE"}
        raise


def _await_esm(ctx, lam, uuid: str, want: str) -> dict:
    """Poll the mapping to a terminal state and FAIL if it does not get there.

    `Creating`/`Enabling`/`Disabling` are transitional; `Enabled`, `Disabled` and `Problem` are not.
    A mapping stuck transitional is a real defect (usually a role the poller cannot use), and an
    emulator that reports `Enabled` and never polls is precisely what the delivery assertions catch.
    """
    last = _poll(lambda: _esm_state(lam, uuid),
                 lambda s: s.get("State") in (want, "Problem", "GONE"),
                 timeout_s=600, interval_s=10)
    if last is None or last.get("State") != want:
        raise AssertionError(
            f"the event source mapping {uuid} is {(last or _esm_state(lam, uuid))!r} and never "
            f"reached {want!r}")
    return last


def _delete_esm(lam, uuid: str) -> str:
    """Delete the mapping and poll until the API says it is gone. An ESM outlives its function's
    delete otherwise."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if _code_of(exc) not in _GONE_CODES:
            raise
        return "GONE"
    last = _poll(lambda: _esm_state(lam, uuid), lambda s: s.get("State") == "GONE",
                 timeout_s=300, interval_s=10)
    if last is None:
        raise AssertionError(
            f"event source mapping {uuid} was still listed 300s after its delete: "
            f"{_esm_state(lam, uuid)!r}")
    return "GONE"


def _await_group_offsets(ctx, base: dict, group_id: str, want: int,
                         timeout_s: float) -> dict:
    """Poll the coordinator until the event-source poller's committed offsets SUM to `want`.

    A single read races the poller's commits, and the race is per-partition: with every record
    already in the sink, `list_group_offsets` can report one partition fully committed and the
    others not yet. So this is a bounded poll on an observable condition,
    and the value it converges to is what the "the disabled mapping commits nothing" assertion is
    later compared against.
    """
    last = {}
    deadline = time.monotonic() + timeout_s
    while True:
        got = _invoke(ctx, dict(base, op="group_offsets", group_id=group_id))
        last = got
        if got.get("ok") and sum(v for v in (got.get("offsets") or {}).values()) >= want:
            return got
        if time.monotonic() >= deadline:
            return last
        time.sleep(2)


def _await_group_members(ctx, base: dict, group_id: str, want: int,
                        timeout_s: float) -> dict:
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


def _scan_sink(ddb, table: str) -> dict:
    """Every item in the sink table, keyed by (partition, offset). Paginated: the accounts are
    shared and a single Scan page is never a guarantee of completeness."""
    items, kwargs = {}, {"TableName": table, "ConsistentRead": True}
    while True:
        page = ddb.scan(**kwargs)
        for it in page.get("Items", []):
            items[(int(it["partition"]["N"]), int(it["offset"]["N"]))] = it
        if not page.get("LastEvaluatedKey"):
            return items
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def _await_items(ddb, table: str, want: int, *, timeout_s: float) -> dict:
    """Poll the sink table until it holds `want` distinct coordinates, or the deadline passes."""
    t0 = time.monotonic()
    deadline = t0 + timeout_s
    items = {}
    while True:
        items = _scan_sink(ddb, table)
        if len(items) >= want:
            print(f"[check] sink reached {len(items)!r} items after "
                  f"{time.monotonic() - t0:.0f}s of this wait")
            return items
        if time.monotonic() >= deadline:
            return items
        time.sleep(5)


def _hdrs_of(item) -> list:
    """The headers the POLLER encoded, decoded back to (name, bytes) pairs.

    The MSK event source mapping renders a header value as a JSON array of **SIGNED** bytes — Java
    `byte` semantics, range -128..127 — so a produced 0xff arrives as `-1`, not as `255`, and a
    `bytes(bytearray(v))` decode raises `ValueError: byte must be in range(0, 256)` on a high byte.
    `& 0xFF` is the whole conversion, and getting it wrong is exactly the kind of silent corruption
    this assertion exists to catch, so it is done here rather than by weakening what the header is
    compared against.
    """
    out = []
    for h in json.loads(item["headers_json"]["S"]):
        for k, v in h.items():
            out.append((k, None if v is None else bytes((int(x) & 0xFF) for x in v)))
    return out


_PARTITIONS = 3
# Interleaved so the filter cannot be satisfied by a prefix or a suffix of the log: with 12 matching
# and 12 non-matching alternating across 3 partitions, every partition holds both kinds and a poller
# that stops early, or that delivers whole batches unfiltered, lands on a wrong count rather than on
# a coincidentally right one.
_N_MATCH = 12
_N_SKIP = 12
_ESM_BATCH = 10

# The value shape the filter selects on. A JSON object, because Lambda's Kafka event filtering
# matches against the record value parsed as JSON. The discriminator is a whole word rather
# than a prefix so a target doing substring matching is not accidentally right.
_MATCH_KIND = "ship"
_SKIP_KIND = "hold"
_FILTER = {"Filters": [{"Pattern": json.dumps({"value": {"kind": [_MATCH_KIND]}})}]}
# An empty FILTERS LIST is NOT how Lambda clears
# criteria. "Your filters are logically ORed together... if none of your filters are satisfied,
# Lambda discards the record" (Lambda event-filtering docs) -- with Filters=[] there are zero
# filters to satisfy, so an OR over an empty set is never true and EVERY record is discarded
# forever, not merely delayed. The documented way to remove filter
# criteria entirely is an EMPTY FilterCriteria OBJECT, with no "Filters" key at all:
# https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html#filtering-cli
# ("...run the following update-event-source-mapping command with an empty FilterCriteria object.
#  --filter-criteria '{}'"). That is the value under test here.
_NO_FILTER = {}


def _value(kind: str, i: int) -> bytes:
    """The record body. A JSON object so the filter has something to match, carrying a NUL and a
    0xff byte in a separate field so a poller that round-trips the value through a text codec is
    caught even when the filter behaves — those two bytes are what a base64 `value` in the event
    payload is supposed to preserve."""
    return json.dumps({"kind": kind, "i": i,
                       "blob": base64.b64encode(b"\x00\xff-sim2real").decode()}).encode()


# The post-clear records carry `i` values from here up, so none collides with an original one.
_RELEASE_BASE = 999
# How many post-clear records may be discarded before one must be delivered: after this many
# discards one more record is produced, and its discard too is the FAIL. Each discard is a
# committed offset with no sink item, so the bound counts observed events rather than seconds.
_MAX_RELEASE_PROBES = 10


def _committed_at(ctx, base: dict, group_id: str, key: str):
    """The group's committed offset for one `topic:partition`, or None when unreadable."""
    got = _invoke(ctx, dict(base, op="group_offsets", group_id=group_id))
    return (got.get("offsets") or {}).get(key) if got.get("ok") else None


def _await_release(ctx, esm, uuid: str, base: dict, group_id: str, ddb, table: str,
                   sink_fn: str, topic: str):
    """Produce a non-matching record after the cleared filter until one is DELIVERED.

    The update has completed on the control plane by now, but the poller that applies the new
    criteria is a separate fleet: a record it fetched while the old filter was still loaded is
    discarded and committed, which is the documented fate of a non-matching record, not a lost
    one. So each record is decided by an observation rather than a window: in the sink means
    released; committed past (the group's offset beyond it) with no sink item means discarded
    under the old filter, and the next record is produced. A sink item is written inside the
    invocation and the offset is committed after it returns, so the sink is re-read AFTER the
    offset to keep the two in that order. Returns (coordinate, item, discarded coordinates).
    """
    key = f"{topic}:0"
    discarded: list = []
    while True:
        i = _RELEASE_BASE + len(discarded)
        # Per record: a discard is decided within seconds, so earlier ones never eat into the
        # wait of the record that is finally delivered.
        deadline = time.monotonic() + 900
        after = _invoke(ctx, dict(base, op="produce",
                                          records=[[None, _b64(_value(_SKIP_KIND, i)), 0, None]]))
        if not after.get("ok"):
            raise _dp_fail(
                f"producing the post-clear record to {topic!r} failed: "
                f"errors={after.get('errors')!r}")
        coord = (after["metadata"][0]["partition"], after["metadata"][0]["offset"])
        t0 = time.monotonic()
        while True:
            items = _scan_sink(ddb, table)
            if coord in items:
                print(f"[check] post-clear record {coord!r} delivered after "
                      f"{time.monotonic() - t0:.0f}s; discarded before it: {discarded!r}")
                return coord, items[coord], discarded
            committed = _committed_at(ctx, base, group_id, key)
            if committed is not None and committed > coord[1]:
                items = _scan_sink(ddb, table)
                if coord in items:
                    continue
                print(f"[check] post-clear record {coord!r} committed past (offset {committed!r}) "
                      f"with no delivery: the poller still held the old filter")
                discarded.append(coord)
                break
            if time.monotonic() >= deadline:
                diag = _sink_diagnostics(ctx, sink_fn)
                raise AssertionError(
                    f"after FilterCriteria was cleared, the newly produced record with kind "
                    f"{_SKIP_KIND!r} at {coord!r} was neither delivered nor committed past within "
                    f"the bounded wait (committed offset {committed!r}); earlier post-clear "
                    f"records discarded: {discarded!r}; the sink holds {sorted(items)!r} and the "
                    f"mapping is {_esm_state(esm, uuid)!r}. Sink log tail: {diag}")
            time.sleep(2)
        if len(discarded) > _MAX_RELEASE_PROBES:
            diag = _sink_diagnostics(ctx, sink_fn)
            raise AssertionError(
                f"after FilterCriteria was cleared, every newly produced record with kind "
                f"{_SKIP_KIND!r} was committed past without delivery: {discarded!r}. The "
                f"mapping is {_esm_state(esm, uuid)!r}, so the cleared filter still discards the "
                f"kind it used to exclude. Without this beat the suppression above is "
                f"indistinguishable from a wiring that never delivered a non-matching record at "
                f"all. Sink log tail: {diag}")


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing", "dp:native", "net:private",
      "plane:data")
def run(ctx) -> None:
    """An MSK event source mapping with FilterCriteria delivers only records whose JSON value
    matches and commits past the rest; once the filter is cleared a new non-matching record is
    delivered and none of the discarded ones is redelivered."""
    up = _bring_up(ctx)
    lam = up["lam"]
    ddb = ctx.client("dynamodb")
    extra: list = []
    try:
        table = _sink_table(ctx, ddb)
        _sink_name, sink_role_arn = _sink_role(ctx, up["iam"], table, up["account"])
        sink_fn = _deploy(ctx, lam, sink_role_arn, _SINK_SRC, prefix="sim2real-behav-kdp-sink-fn-",
                          env={"TABLE": table})

        topic = ctx.unique_name("sim2real-behav-kdp-filter-")
        base = {"bootstrap": up["bootstrap"], "topic": topic,
                "security_protocol": "SASL_SSL", "sasl_mechanism": "AWS_MSK_IAM"}
        _create_topic(ctx, base, partitions=_PARTITIONS)

        esm = _esm_client(ctx)
        group_id = ctx.unique_name("sim2real-behav-kdp-esmgroup-")
        # The create stays on the non-retrying client: CreateEventSourceMapping is not idempotent,
        # and a retry after a dropped response would leave a second mapping on the same topic.
        uuid = _create_esm(ctx, lam, up["cluster_arn"], sink_fn, topic, group_id,
                           filter_criteria=_FILTER)
        extra.append(("event source mapping", lambda: _delete_esm(esm, uuid)))
        state = _await_esm(ctx, esm, uuid, "Enabled")
        # The control plane's own claim about the filter, so a later delivery disagreement is
        # unambiguously the POLLER's and not a mapping that silently dropped the criteria.
        assert state.get("FilterCriteria") == _FILTER, (
            f"GetEventSourceMapping for {uuid} reports FilterCriteria "
            f"{state.get('FilterCriteria')!r}, not the {_FILTER!r} passed to "
            f"CreateEventSourceMapping")

        # ---- produce both kinds, interleaved across every partition --------------------------
        records, expect_match, expect_skip = [], [], []
        for i in range(_N_MATCH + _N_SKIP):
            kind = _MATCH_KIND if i % 2 == 0 else _SKIP_KIND
            idx = i // 2
            records.append([None, _b64(_value(kind, idx)), i % _PARTITIONS, None])
        prod = _invoke(ctx, dict(base, op="produce", records=records))
        if not prod.get("ok"):
            raise _dp_fail(
                f"producing {len(records)!r} records to {topic!r} failed "
                f"(stage {prod.get('stage')!r}): errors={prod.get('errors')!r} "
                f"flush={prod.get('flush_error')!r}")
        meta = prod["metadata"]
        assert len(meta) == len(records), (
            f"the producer was acked for {len(meta)!r} of {len(records)!r} records: {meta!r}")
        for i, m in enumerate(meta):
            coord = (m["partition"], m["offset"])
            (expect_match if i % 2 == 0 else expect_skip).append(coord)
        assert len(expect_match) == _N_MATCH and len(expect_skip) == _N_SKIP, (
            f"the interleave produced {len(expect_match)!r} matching and {len(expect_skip)!r} "
            f"non-matching coordinates; expected {_N_MATCH} and {_N_SKIP}")

        # ---- 1. the matching records arrive --------------------------------------------------
        items = _await_items(ddb, table, _N_MATCH, timeout_s=600)
        if len(items) < _N_MATCH:
            diag = _sink_diagnostics(ctx, sink_fn)
            raise AssertionError(
                f"the sink holds {len(items)!r} of the {_N_MATCH!r} MATCHING records after the "
                f"bounded wait; the mapping is {_esm_state(esm, uuid)!r}. Coordinates delivered: "
                f"{sorted(items)!r}, expected at least {sorted(expect_match)!r}. Sink log tail: "
                f"{diag}")
        for coord in expect_match:
            assert coord in items, (
                f"the matching record at partition/offset {coord!r} was never delivered; the sink "
                f"holds {sorted(items)!r}")
            got = base64.b64decode(items[coord]["value_b64"]["S"])
            expected = _value(_MATCH_KIND, expect_match.index(coord))
            assert got == expected, (
                f"the record delivered at {coord!r} carries value {got!r}, not the {expected!r} the "
                f"native producer was acked for")

        # ---- 3. the structural barrier: the poller committed past EVERYTHING -----------------
        total = len(records)
        offsets = _await_group_offsets(ctx, base, group_id, total,
                                       timeout_s=600)
        assert offsets.get("ok"), (
            f"could not read the poller's committed offsets for group {group_id!r} over the admin "
            f"protocol: {offsets!r}. Without them the absence below has no barrier behind it")
        committed = offsets.get("offsets") or {}
        assert sum(committed.values()) == total, (
            f"the event-source poller's committed offsets for {group_id!r} sum to "
            f"{sum(committed.values())!r} ({committed!r}) after {total!r} records were produced. "
            f"Until they reach {total!r} the poller has not demonstrably read the non-matching "
            f"records, so their absence from the sink proves nothing")
        print(f"[check] poller committed past all {total!r} records: {committed!r}")

        # ---- 2. the absence, as an exact set difference --------------------------------------
        items = _scan_sink(ddb, table)
        delivered = set(items)
        assert delivered == set(expect_match), (
            f"the sink holds {sorted(delivered)!r}. Expected EXACTLY the {_N_MATCH!r} matching "
            f"coordinates {sorted(expect_match)!r}; the extra coordinates "
            f"{sorted(delivered - set(expect_match))!r} are records whose value kind is "
            f"{_SKIP_KIND!r} and which FilterCriteria {_FILTER!r} should have discarded, and the "
            f"poller has already committed past every one of them")

        # ---- 4. clear the filter -------------------------------------------------------------
        cleared = _update_esm_filter(ctx, esm, uuid, _NO_FILTER)
        assert not (cleared.get("FilterCriteria") or {}).get("Filters"), (
            f"after UpdateEventSourceMapping with {_NO_FILTER!r} the mapping still reports "
            f"FilterCriteria {cleared.get('FilterCriteria')!r}")

        # ---- 5. a NEWLY produced non-matching record is now delivered ------------------------
        released_coord, released_item, discarded = _await_release(
            ctx, esm, uuid, base, group_id, ddb, table, sink_fn, topic)
        got = base64.b64decode(released_item["value_b64"]["S"])
        assert got == _value(_SKIP_KIND, _RELEASE_BASE + len(discarded)), (
            f"the released record at {released_coord!r} carries value {got!r}, not the "
            f"{_value(_SKIP_KIND, _RELEASE_BASE + len(discarded))!r} the producer was acked for")

        # ---- 6. and the originally discarded records were NOT rewound ------------------------
        final = set(_scan_sink(ddb, table))
        assert final == set(expect_match) | {released_coord}, (
            f"after the filter was cleared the sink holds {sorted(final)!r}; expected exactly the "
            f"{_N_MATCH!r} matching coordinates plus the one released record "
            f"{released_coord!r}. The unexpected coordinates "
            f"{sorted(final - set(expect_match) - {released_coord})!r} are records the poller had "
            f"already committed past (the {_N_SKIP!r} originally discarded ones and the "
            f"post-clear discards {discarded!r}), so clearing the filter must not have brought "
            f"them back")
        print(f"[check] filter cleared: {released_coord!r} delivered, "
              f"{sorted(set(expect_skip))!r} still absent")
    except BaseException as subject:
        # The body's own failure is the verdict; a teardown failure is attached, never substituted.
        try:
            _teardown(ctx, up, extra=list(reversed(extra)))
        except Exception as td:
            subject.add_note(f"teardown also failed: {td!r}")
        raise
    else:
        _teardown(ctx, up, extra=list(reversed(extra)))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
