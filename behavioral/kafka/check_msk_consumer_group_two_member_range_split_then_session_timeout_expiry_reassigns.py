"""msk-consumer-group-two-member-range-split-then-session-timeout-expiry-reassigns."""
from __future__ import annotations

import base64
import json
import os
import signal
import subprocess
import sys
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "msk-consumer-group-two-member-range-split-then-session-timeout-expiry-reassigns"
GROUP = 'native-dataplane-consumer-group'
SERVICES = ['kafka']

# MSK Serverless offers only SASL/IAM over TLS on 9098, the only port the security group needs.
_IAM_PORT = 9098

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real", "Value": "kafka-dataplane"},
]


# Marks a data-plane failure so a message carrying "Connection refused" or "timed out" is not
# mistaken for an environment error.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


# Real MSK brokers resolve only to addresses inside the cluster's own VPC, so the ops run on the
# in-VPC runner with kafka-python, the client a customer uses: the SASL/IAM handshake, the record
# format and the consumer-group protocol are the real ones. The handler makes no assertions and
# never raises; every failure is a return value asserted on in this file.

_HANDLER_SRC = r'''"""The MSK data-plane ops, run in this process on the in-VPC runner.

They make no assertions and never raise: every failure is a return value asserted on in the check.
"""
import base64, json, os, socket, ssl, time, traceback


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


class _Line(object):
    """Newline-delimited JSON over a pipe fd, with a timeout. No third-party dependency and no
    `multiprocessing`: os.fork(), os.pipe() and select() are all it needs."""

    def __init__(self, fd):
        self.fd = fd
        self.buf = b""

    def read(self, timeout):
        import select
        end = time.monotonic() + timeout
        while True:
            nl = self.buf.find(b"\n")
            if nl >= 0:
                line, self.buf = self.buf[:nl], self.buf[nl + 1:]
                return json.loads(line.decode())
            left = end - time.monotonic()
            if left <= 0:
                return None
            r, _w, _x = select.select([self.fd], [], [], min(left, 0.5))
            if not r:
                continue
            chunk = os.read(self.fd, 65536)
            if not chunk:
                return None
            self.buf += chunk

    def write(self, obj):
        os.write(self.fd, (json.dumps(obj) + "\n").encode())


def _member_child(event, name, to_parent, from_parent):
    """One consumer group MEMBER, running in a forked child. Never returns.

    Two members must be alive in the group AT THE SAME INSTANT for a rebalance to exist at all, and
    two sequential ops cannot achieve that. Separate PROCESSES rather than threads for one reason:
    the parent has to silence a member ABRUPTLY, with no LeaveGroup, and SIGSTOP on a process
    freezes its heartbeat thread along with everything else. A thread cannot be frozen from
    outside, and every in-process way to stop kafka-python heartbeating either reaches into private
    state or sends the LeaveGroup that would turn this into a graceful handover — which is the
    weaker property.

    EVERY poll drains into `seen`, including the polls whose only purpose is to keep the member
    alive between commands. A poll whose return value is dropped silently CONSUMES those records
    and advances the position past them, so an idle keepalive poll would eat the very records the
    next command has to report.
    """
    from kafka import OffsetAndMetadata, TopicPartition
    from kafka import KafkaConsumer
    from kafka.coordinator.assignors.range import RangePartitionAssignor
    seen = []
    cons = None

    def _meta():
        gm = cons.group_metadata()
        return {"generation": gm.generation_id, "member_id": gm.member_id,
                "state": str(getattr(gm, "state", None)),
                "assignment": sorted(tp.partition for tp in cons.assignment())}

    def _pump(timeout_ms=400):
        for _tp, msgs in cons.poll(timeout_ms=timeout_ms).items():
            for m in msgs:
                seen.append(_rec(m))

    def _per_partition_offsets():
        by = {}
        for r in seen:
            by.setdefault(r["partition"], []).append(r["offset"])
        return {p: sorted(set(offs)) for p, offs in by.items()}

    try:
        kw = _conn(event)
        kw.update(group_id=event["group_id"], auto_offset_reset="earliest",
                  enable_auto_commit=False,
                  session_timeout_ms=int(event["session_timeout_ms"]),
                  heartbeat_interval_ms=int(event["heartbeat_interval_ms"]),
                  max_poll_interval_ms=int(event["max_poll_interval_ms"]),
                  # Pinned to ONE assignor so the split below is the RangeAssignor's exact output
                  # and not whichever strategy the two members happened to agree on.
                  partition_assignment_strategy=[RangePartitionAssignor],
                  client_id="sim2real-member-%s" % name)
        cons = KafkaConsumer(**kw)
        cons.subscribe([event["topic"]])
        to_parent.write({"ev": "up", "member": name})
        while True:
            cmd = from_parent.read(0.3)
            if cmd is None:
                _pump()
                continue
            what = cmd.get("cmd")
            if what == "join":
                end = time.monotonic() + float(cmd.get("budget_s", 120))
                while not cons.assignment() and time.monotonic() < end:
                    _pump(1000)
                to_parent.write(dict(_meta(), ev="joined", member=name))
            elif what == "await":
                # Two shapes: `per_partition` (every assigned partition has at least n records) and
                # `total` (this member has seen n records in all). The survivor's post-rebalance
                # read needs `total`, because on the dead member's partitions it resumes at the
                # committed offset and can never reach a full per-partition count.
                end = time.monotonic() + float(cmd.get("budget_s", 60))
                per = cmd.get("per_partition")
                total = cmd.get("total")
                while time.monotonic() < end:
                    _pump(1000)
                    if total is not None and len(seen) >= int(total):
                        break
                    if per is not None:
                        got = _per_partition_offsets()
                        want = sorted(tp.partition for tp in cons.assignment())
                        if want and all(len(got.get(p, [])) >= int(per) for p in want):
                            break
                to_parent.write(dict(_meta(), ev="seen", member=name, records=seen,
                                     per_partition=_per_partition_offsets()))
            elif what == "report":
                _pump()
                to_parent.write(dict(_meta(), ev="report", member=name, records=seen,
                                     per_partition=_per_partition_offsets()))
            elif what == "commit_through":
                # PER PARTITION, deliberately: committing over "the first n records seen" would
                # split n arbitrarily across two partitions and the coordinator's recorded offsets
                # would not be a number the check could predict.
                n = int(cmd["n"])
                got = _per_partition_offsets()
                by_tp = {}
                for p in sorted(tp.partition for tp in cons.assignment()):
                    offs = got.get(p, [])
                    if len(offs) >= n:
                        by_tp[TopicPartition(event["topic"], p)] = offs[n - 1]
                try:
                    cons.commit({tp: OffsetAndMetadata(o + 1, "", -1)
                                 for tp, o in by_tp.items()})
                    to_parent.write(dict(
                        _meta(), ev="committed", member=name, refused=False,
                        committed={"%d" % tp.partition: o + 1 for tp, o in by_tp.items()}))
                except Exception as exc:
                    to_parent.write(dict(_err(exc), ev="committed", member=name, refused=True))
            elif what == "freeze":
                # Report the generation this member believes it is in, then go SILENT: no poll, so
                # no rejoin can happen behind the parent's back. The parent SIGSTOPs the whole
                # process next, which freezes the heartbeat thread too — the only way to make the
                # coordinator expire the member on its own session timer rather than being told.
                frozen = _meta()
                frozen_offsets = _per_partition_offsets()
                to_parent.write(dict(frozen, ev="frozen", member=name,
                                     per_partition=frozen_offsets))
                while True:
                    nxt = from_parent.read(0.2)
                    if nxt is None:
                        continue
                    if nxt.get("cmd") != "stale_commit":
                        to_parent.write({"ev": "error", "member": name,
                                         "error": "unexpected %r while frozen" % (nxt,)})
                        continue
                    # The FIRST thing after SIGCONT, deliberately: the heartbeat thread resumes at
                    # the same instant and would eventually rejoin and refresh the generation, so
                    # the stale commit must go out before a network round trip can complete.
                    n = int(nxt.get("n", 1))
                    bump = int(nxt.get("offset_bump", 3))
                    by_tp, attempted = {}, {}
                    for p, offs in sorted(frozen_offsets.items()):
                        if len(offs) >= n:
                            tgt = offs[n - 1] + 1 + bump
                            by_tp[TopicPartition(event["topic"], p)] = tgt
                            attempted["%d" % p] = tgt
                    try:
                        cons.commit({tp: OffsetAndMetadata(o, "", -1)
                                     for tp, o in by_tp.items()})
                        to_parent.write(dict(
                            ev="stale_commit", member=name, refused=False,
                            frozen_generation=frozen["generation"], attempted=attempted))
                    except Exception as exc:
                        to_parent.write(dict(
                            _err(exc), ev="stale_commit", member=name, refused=True,
                            frozen_generation=frozen["generation"], attempted=attempted))
                    break
            elif what == "exit":
                break
            else:
                to_parent.write({"ev": "error", "member": name,
                                 "error": "unknown cmd %r" % (what,)})
    except Exception as exc:
        try:
            to_parent.write(dict(_err(exc), ev="fatal", member=name,
                                 traceback=traceback.format_exc()[-1200:]))
        except Exception:
            pass
    finally:
        try:
            if cons is not None:
                cons.close()
        except Exception:
            pass
        # os._exit, never return: a forked child that returned would carry on as a second copy
        # of the op and write a second result.
        os._exit(0)


def _spawn_member(event, name):
    """Fork one member. Returns (pid, to_child, from_child)."""
    c_r, p_w = os.pipe()   # parent -> child
    p_r, c_w = os.pipe()   # child  -> parent
    pid = os.fork()
    if pid == 0:
        os.close(p_w)
        os.close(p_r)
        _member_child(event, name, _Line(c_w), _Line(c_r))
        os._exit(0)         # unreachable: _member_child never returns
    os.close(c_r)
    os.close(c_w)
    return pid, _Line(p_w), _Line(p_r)


def _group_session(event, budget_s):
    """Two members in one group, a real session-timeout expiry, and the reassignment after it.

    Sequenced from the parent process so every transition is a returned VALUE and no assertion ever
    lives in the op. The members are forked BEFORE the parent builds any Kafka client:
    kafka-python 3.0.10 drives its admin client on an asyncio loop, and forking a process that
    already owns one duplicates that loop's fds into the child.
    """
    import signal
    out = {"ok": False, "stage": "fork"}
    kids = {}
    n_parts = int(event.get("partitions", 4))
    try:
        for name in ("A", "B"):
            pid, to_c, from_c = _spawn_member(event, name)
            kids[name] = {"pid": pid, "to": to_c, "from": from_c}
            out["%s_up" % name] = from_c.read(90)

        # The admin client is built here -- after the forks, before anything else needs it. Both
        # orderings matter: forking a process that already owns kafka-python's asyncio loop would
        # duplicate its fds into the children, and the stable-group barrier below cannot run without
        # DescribeGroups.
        from kafka.admin import KafkaAdminClient
        out["stage"] = "admin_connect"
        admin, out["admin_connect_attempts"] = _retry(
            lambda: KafkaAdminClient(**_conn(event)), min(budget_s, 120))
        group = event["group_id"]

        def _assigned(asg):
            """The partition list out of a DescribeGroups `member_assignment`, whatever shape it
            arrives in.

            kafka-python decodes the assignment BYTES into a ConsumerProtocolAssignment and only
            then runs the whole group through `to_dict()`, which converts nested ApiData into plain
            dicts — so in practice this is a dict with an `assigned_partitions` list, not the object
            with a `.partitions()` method the class advertises. Both are handled, and a shape that
            is neither returns None rather than an empty list, so the caller can tell "the
            coordinator recorded no partitions" from "this code could not read them"."""
            if asg is None:
                return None
            try:
                return sorted(tp.partition for tp in asg.partitions())
            except Exception:
                pass
            if isinstance(asg, dict):
                for key in ("assigned_partitions", "assignment"):
                    items = asg.get(key)
                    if isinstance(items, list):
                        parts = []
                        for it in items:
                            if isinstance(it, dict):
                                parts.extend(it.get("partitions") or [])
                            elif isinstance(it, (list, tuple)) and len(it) == 2:
                                parts.extend(it[1] or [])
                        return sorted(int(p) for p in parts)
            return None

        def _describe():
            """The COORDINATOR's own view of the group. Note the field names: kafka-python 3.0.10
            passes DescribeGroupsResponse straight through `to_dict()`, so the state is under
            `group_state` and the protocol under `protocol_data` — a `.get("state")` reads None on
            a perfectly healthy group and would turn this into an unfailable assertion.

            `member_assignment` is decoded by the client into a ConsumerProtocolAssignment, so
            `partitions()` yields the assignment the coordinator STORED for each member. That is a
            strictly stronger witness than a member's own belief about what it owns."""
            try:
                d = (admin.describe_groups([group]) or {}).get(group) or {}
                per_member, raw = {}, []
                for m in (d.get("members") or []):
                    asg = m.get("member_assignment")
                    per_member[str(m.get("client_id"))] = _assigned(asg)
                    raw.append(repr(asg)[:300])
                return {"state": d.get("group_state"), "members": len(d.get("members") or []),
                        "raw_member_assignments": raw,
                        "protocol": d.get("protocol_data"),
                        "protocol_type": d.get("protocol_type"),
                        "error": d.get("error"),
                        "coordinator_assignments": per_member,
                        "client_ids": sorted(per_member)}
            except Exception as exc:
                return {"probe_error": "%s: %s" % (type(exc).__name__, exc)}

        def _group_offsets_now():
            try:
                got = admin.list_group_offsets(group) or {}
                return {"%s:%d" % (tp.topic, tp.partition): md.offset
                        for tp, md in (got.get(group) or {}).items()}
            except Exception as exc:
                return {"error": "%s: %s" % (type(exc).__name__, exc)}

        out["stage"] = "join_both"
        for name in ("A", "B"):
            kids[name]["to"].write({"cmd": "join", "budget_s": 120})
        for name in ("A", "B"):
            out["%s_joined" % name] = kids[name]["from"].read(180)

        # The first `joined` report is NOT the split, and reading it as one is a race: whichever
        # member joins first is briefly ALONE in the group and is assigned all four partitions, so
        # it reports [0,1,2,3] while the other member reports [2,3]. The authoritative
        # assignment is the one that exists once the coordinator says the group is Stable WITH BOTH
        # MEMBERS -- so wait for that, then ask both again. The children pump their consumers while
        # idle, which is what lets the second rebalance complete without a command.
        out["stage"] = "stable_two_members"
        snap = {}
        end = time.monotonic() + 150
        while time.monotonic() < end:
            snap = _describe()
            if snap.get("state") == "Stable" and snap.get("members") == 2:
                break
            time.sleep(3)
        out["describe_two_members"] = snap
        for name in ("A", "B"):
            kids[name]["to"].write({"cmd": "report"})
            out["%s_split" % name] = kids[name]["from"].read(90)

        # The records are produced ONLY NOW, after the group has settled. Seeding the topic earlier
        # would let the briefly-alone first member consume partitions it is about to lose, and its
        # `seen` list would then carry coordinates from a partition the OTHER member owns -- which is
        # indistinguishable, later, from the redelivery this check exists to rule out.
        out["stage"] = "produce"
        out["produce"] = _produce(dict(event, records=event["records"]), min(budget_s, 180))

        out["stage"] = "drain_and_commit"
        n = int(event.get("commit_through", 5))
        for name in ("A", "B"):
            kids[name]["to"].write({"cmd": "await", "per_partition": n, "budget_s": 90})
            out["%s_pre" % name] = kids[name]["from"].read(120)
            kids[name]["to"].write({"cmd": "commit_through", "n": n})
            out["%s_committed" % name] = kids[name]["from"].read(90)

        out["offsets_before_expiry"] = _group_offsets_now()

        out["stage"] = "freeze_B"
        kids["B"]["to"].write({"cmd": "freeze"})
        out["B_frozen"] = kids["B"]["from"].read(90)
        os.kill(kids["B"]["pid"], signal.SIGSTOP)
        out["B_sigstopped"] = True

        # The coordinator's OWN session timer is the only thing that can remove B now: nothing told
        # it B was leaving, and B's whole process — heartbeat thread included — is frozen.
        out["stage"] = "await_expiry"
        t0 = time.monotonic()
        rep = {}
        end = time.monotonic() + float(event.get("expiry_wait_s", 240))
        states = []
        while time.monotonic() < end:
            # A is driven while waiting: a rebalance only COMPLETES when the surviving member
            # rejoins, and in kafka-python that happens inside its poll.
            kids["A"]["to"].write({"cmd": "report"})
            rep = kids["A"]["from"].read(40) or {}
            snap = _describe()
            states.append(snap.get("state"))
            if snap.get("members") == 1:
                out["expiry_seconds"] = round(time.monotonic() - t0, 1)
                break
            time.sleep(2)
        out["describe_after_expiry"] = snap
        out["states_observed"] = states
        out["A_during_expiry"] = rep

        out["stage"] = "survivor_reassigned"
        end = time.monotonic() + 150
        while time.monotonic() < end:
            kids["A"]["to"].write({"cmd": "report"})
            rep = kids["A"]["from"].read(40) or {}
            snap = _describe()
            # Both halves, together: the member believes it owns everything AND the coordinator has
            # come back to Stable. `describe_after_expiry` above is captured at the instant the
            # member count drops, when the group is legitimately still mid-rebalance.
            if (len(rep.get("assignment") or []) == n_parts
                    and snap.get("state") == "Stable"):
                break
            time.sleep(2)
        out["A_reassigned"] = rep
        out["describe_after_reassign"] = snap

        out["stage"] = "survivor_drains"
        kids["A"]["to"].write({"cmd": "await", "total": int(event["survivor_total"]),
                               "budget_s": 90})
        out["A_after"] = kids["A"]["from"].read(120)
        out["offsets_after_drain"] = _group_offsets_now()

        out["stage"] = "control_third_member"
        pid, to_c, from_c = _spawn_member(event, "C")
        kids["C"] = {"pid": pid, "to": to_c, "from": from_c}
        out["C_up"] = from_c.read(90)
        to_c.write({"cmd": "join", "budget_s": 120})
        out["C_joined"] = from_c.read(180)
        end = time.monotonic() + 150
        while time.monotonic() < end:
            kids["A"]["to"].write({"cmd": "report"})
            rep = kids["A"]["from"].read(40) or {}
            snap = _describe()
            if snap.get("members") == 2 and len(rep.get("assignment") or []) == 2:
                break
            time.sleep(2)
        out["describe_with_control"] = snap
        out["A_with_control"] = rep
        to_c.write({"cmd": "report"})
        out["C_report"] = from_c.read(90)

        out["stage"] = "stale_commit"
        kids["B"]["to"].write({"cmd": "stale_commit", "n": n,
                               "offset_bump": int(event.get("stale_offset_bump", 3))})
        os.kill(kids["B"]["pid"], signal.SIGCONT)
        out["B_stale_commit"] = kids["B"]["from"].read(120)
        out["offsets_after_stale_commit"] = _group_offsets_now()

        out["ok"] = True
        out["stage"] = None
    except Exception as exc:
        out.update(_err(exc))
        out["traceback"] = traceback.format_exc()[-1500:]
    finally:
        for kid in kids.values():
            try:
                os.kill(kid["pid"], signal.SIGCONT)
            except Exception:
                pass
        for kid in kids.values():
            try:
                kid["to"].write({"cmd": "exit"})
            except Exception:
                pass
        time.sleep(2)
        for kid in kids.values():
            try:
                os.kill(kid["pid"], signal.SIGKILL)
            except Exception:
                pass
            try:
                os.waitpid(kid["pid"], 0)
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
              "group_offsets": _group_offsets, "group_session": _group_session}.get(op)
        if fn is None:
            return {"ok": False, "stage": "dispatch", "error": "unknown op %r" % (op,)}
        return fn(event, budget)
    except Exception as exc:
        return {"ok": False, "stage": "handler", "type": type(exc).__name__,
                "error": "%s: %s" % (type(exc).__name__, exc),
                "traceback": traceback.format_exc()[-1500:]}
'''


def _dp_fail(msg: str) -> AssertionError:
    """A data-plane failure, returned rather than raised so a call site keeps `from exc`."""
    return AssertionError(f"{DATAPLANE_MARKER}: {msg}")


def _never_ready(msg: str):
    """A resource accepted but never ready; returned so a call site keeps ``from exc`` chaining."""
    return AssertionError(msg)


def _code_of(exc: ClientError) -> str:
    """The error code with its Exception/Fault suffix stripped; compare against the base form."""
    code = exc.response.get("Error", {}).get("Code") or ""
    for suffix in ("Exception", "Fault"):
        if code.endswith(suffix) and len(code) > len(suffix):
            return code[: -len(suffix)]
    return code


def _poll(probe, predicate, *, timeout_s: float, interval_s: float):
    """Poll `probe` until `predicate`; return the observation, or None on timeout."""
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


# ---- the handler's ops, run on the in-VPC runner ---------------------------------------------

# Each op runs in a fresh interpreter, because the group op forks its members and a multi-threaded
# runner process must not fork. MSK IAM signs as an OAUTHBEARER token with the credentials
# ctx.subprocess_env() hands that interpreter, the run's own.
_OP_RUNNER = r'''
import base64, json, sys, time

from botocore.auth import SigV4QueryAuth
from botocore.awsrequest import AWSRequest
from botocore.session import Session

try:
    from kafka.net.sasl.oauth import AbstractTokenProvider
except ImportError:  # kafka-python before 3.0
    from kafka.sasl.oauth import AbstractTokenProvider

job = json.loads(sys.stdin.read())
session = Session()
region = session.get_config_variable("region")


class _Provider(AbstractTokenProvider):
    def token(self):
        request = AWSRequest(
            method="GET", url=f"https://kafka.{region}.amazonaws.com/?Action=kafka-cluster%3AConnect")
        frozen = session.get_credentials().get_frozen_credentials()
        SigV4QueryAuth(frozen, "kafka-cluster", region, expires=900).add_auth(request)
        signed = request.url + "&User-Agent=sim2real-kafka-check"
        return base64.urlsafe_b64encode(signed.encode()).decode().rstrip("=")


class _Remaining:
    end = time.monotonic() + job["budget"]

    def get_remaining_time_in_millis(self):
        return int(max(0.0, self.end - time.monotonic()) * 1000)


ns = {}
exec(compile(job["src"], "<msk-ops>", "exec"), ns)
event = dict(job["event"], token_provider=_Provider())
result = ns["handler"](event, _Remaining())
with open(job["out"], "w") as f:
    json.dump(result, f)
'''


def _invoke(ctx, payload: dict) -> dict:
    """Run one handler op in a fresh interpreter on the in-VPC runner and return its result."""
    left = ctx.time_left()
    budget = _FN_TIMEOUT_S if left is None else max(1.0, min(_FN_TIMEOUT_S, left - 5.0))
    with tempfile.TemporaryDirectory() as tmp:
        out_path = os.path.join(tmp, "result.json")
        job = {"src": _HANDLER_SRC, "event": payload, "budget": budget, "out": out_path}
        # Its own session, so a timeout kills the interpreter and every member it forked together.
        proc = subprocess.Popen([sys.executable, "-c", _OP_RUNNER], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env=ctx.subprocess_env(), start_new_session=True)
        try:
            _out, err = proc.communicate(json.dumps(job), timeout=budget + 60)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
            raise
        if not os.path.exists(out_path):
            raise AssertionError(
                f"the op {payload.get('op')!r} returned no result (exit {proc.returncode}): "
                f"{err[-1500:]}")
        with open(out_path) as f:
            out = json.load(f)
    # Printed so a later failure can be attributed after the cluster is gone.
    summary = {k: v for k, v in out.items() if k != "records"}
    if "records" in out:
        summary["n_records"] = len(out["records"])
    print(f"[check] op={payload.get('op')!r} -> {json.dumps(summary, default=str)[:1200]}")
    return out


# ---- the cluster -----------------------------------------------------------------------------


def _create_serverless_cluster(ctx, msk, net: dict) -> str:
    """An MSK Serverless cluster with SASL/IAM, its delete registered before anything else.

    Serverless reaches ACTIVE in minutes; a provisioned cluster takes 15-30.
    """
    name = ctx.unique_name("sim2real-behav-kdp-")
    arn = msk.create_cluster_v2(
        ClusterName=name,
        Serverless={"VpcConfigs": [{"SubnetIds": net["subnet_ids"],
                                    "SecurityGroupIds": [net["sg_id"]]}],
                    "ClientAuthentication": {"Sasl": {"Iam": {"Enabled": True}}}},
        Tags={t["Key"]: t["Value"] for t in _MANAGED_TAGS})["ClusterArn"]
    # Registered before the ACTIVE poll so a failure cannot strand the cluster; run() also tears it
    # down inline and verifies.
    ctx.on_cleanup(lambda: _delete_cluster(msk, arn))
    return arn


_CLUSTER_GONE = ("NotFound", "ResourceNotFound")


def _cluster_state(msk, arn: str) -> str:
    try:
        return msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
    except ClientError as exc:
        if _code_of(exc) in _CLUSTER_GONE:
            return "GONE"
        raise


def _delete_cluster(msk, arn: str, *, timeout_s: float = 600.0) -> str:
    """DeleteCluster, then poll until it is gone; a refused delete or a cluster not gone in time
    raises. run() calls this inline, so the wait counts against the check's own budget."""
    try:
        msk.delete_cluster(ClusterArn=arn)
    except ClientError as exc:
        if _code_of(exc) not in _CLUSTER_GONE:
            raise
        return "GONE"
    last = _poll(lambda: _cluster_state(msk, arn), lambda s: s == "GONE",
                 timeout_s=timeout_s, interval_s=2)
    state = last or _cluster_state(msk, arn)
    if state != "GONE":
        raise AssertionError(f"MSK cluster {arn} still {state!r} {timeout_s:.0f}s after DeleteCluster")
    return "GONE"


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
        time.sleep(15)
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
        time.sleep(15)
    raise _dp_fail(
        f"{bootstrap} accepted TCP but never served a Kafka metadata request over SASL/IAM within "
        f"{time.monotonic() - t0:.0f}s of the cluster reporting ACTIVE, from inside its own VPC. "
        f"A socket that accepts and a broker that answers are different things and this is the "
        f"second. Last attempt: {last!r}")


def _bring_up(ctx):
    """Create the cluster in the run's private network and wait until its endpoint serves Kafka."""
    ec2, msk = ctx.client("ec2"), ctx.client("kafka")
    net = _network(ctx, ec2)

    cluster_arn = _create_serverless_cluster(ctx, msk, net)
    desc = _poll(lambda: msk.describe_cluster_v2(ClusterArn=cluster_arn)["ClusterInfo"],
                 lambda d: d["State"] in ("ACTIVE", "FAILED"),
                 timeout_s=900, interval_s=15)
    if desc is None:
        raise _never_ready(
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
    return {"msk": msk, "ec2": ec2, "net": net, "cluster_arn": cluster_arn, "bootstrap": bootstrap}


def _teardown(ctx, up: dict, extra=()) -> None:
    """Verified inline teardown, children before parents. Every step runs; if any resource is not
    provably gone it raises once, naming them and the in-flight error of the body, if any."""
    found = sys.exc_info()[1]
    left = []
    steps = list(extra) + [
        (f"msk cluster {up['cluster_arn']}", lambda: _delete_cluster(up["msk"], up["cluster_arn"])),
    ]
    for label, fn in steps:
        try:
            state = fn()
        except Exception as exc:  # noqa: BLE001 — every step runs; all failures are raised below
            left.append(f"{label}: {type(exc).__name__}: {exc}")
            continue
        if label.startswith("msk cluster") and state != "GONE":
            left.append(f"{label} last state {state!r}")
    if left:
        raise AssertionError(
            (f"{found!r}; " if found else "") + f"the inline teardown could not verify removal of {left!r}"
        )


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


# 4 partitions over 2 members separates RangeAssignor ([0,1]/[2,3]) from RoundRobin ([0,2]/[1,3]);
# committing through 5 of 10 leaves exactly 5 uncommitted records per partition.
_PARTITIONS = 4
_PER_PARTITION = 10
_COMMIT_THROUGH = 5
_SESSION_TIMEOUT_MS = 10000
_HEARTBEAT_MS = 3000
# Must exceed the session timeout, or the SURVIVOR gets expelled too while it waits.
_MAX_POLL_INTERVAL_MS = 120000
# The whole group lifecycle runs inside one op; the op's subprocess timeout exceeds this.
_FN_TIMEOUT_S = 600


# timing:real-time — lease: 10 s
@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:native", "net:private", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """Two group members split 4 partitions [0,1]/[2,3] (range); when one is frozen past its session
    timeout, the survivor gets all four in a new generation and reads only above the committed
    offsets, and the evicted member's stale commit is refused UNKNOWN_MEMBER_ID."""
    up = None
    try:
        up = _bring_up(ctx)
        topic = ctx.unique_name("sim2real-behav-kdp-grp-")
        group = ctx.unique_name("sim2real-behav-kdp-cg-")
        base = {"bootstrap": up["bootstrap"], "security_protocol": "SASL_SSL",
                "sasl_mechanism": "AWS_MSK_IAM"}
        _create_topic(ctx, dict(base, topic=topic), partitions=_PARTITIONS)

        # Explicit partition on every record so the assertions can name exact coordinates.
        records, expected = [], {}
        for p in range(_PARTITIONS):
            for i in range(_PER_PARTITION):
                val = b"sim2real-p%d-r%02d-\x00\xff" % (p, i)
                records.append([None, _b64(val), p])
                expected[(p, i)] = val
        # The records travel INTO the group-session op rather than being produced here: the op
        # seeds the topic only after the coordinator reports the group Stable with both members, so
        # neither member can have consumed a partition it is about to lose.
        gs = _invoke(ctx, dict(
            base, op="group_session", topic=topic, group_id=group, partitions=_PARTITIONS,
            records=records,
            session_timeout_ms=_SESSION_TIMEOUT_MS, heartbeat_interval_ms=_HEARTBEAT_MS,
            max_poll_interval_ms=_MAX_POLL_INTERVAL_MS, commit_through=_COMMIT_THROUGH,
            # A's own two partitions in full, plus the five uncommitted records on each of the
            # dead member's two — the exact total the survivor must end up holding.
            survivor_total=(2 * _PER_PARTITION
                            + 2 * (_PER_PARTITION - _COMMIT_THROUGH)),
            expiry_wait_s=240, stale_offset_bump=3))
        if not gs.get("ok"):
            raise _dp_fail(
                f"the two-member group session on {topic!r} failed at stage {gs.get('stage')!r}: "
                f"{gs.get('type')!r} {gs.get('error')!r}; tb={gs.get('traceback')!r}")
        for key in ("A_joined", "B_joined", "A_split", "B_split", "produce", "A_reassigned",
                    "A_after", "B_frozen", "B_stale_commit", "C_joined", "A_with_control",
                    "C_report", "describe_two_members", "describe_after_expiry",
                    "describe_after_reassign", "describe_with_control"):
            assert isinstance(gs.get(key), dict), (
                f"the session reported no {key!r} (got {gs.get(key)!r}); a member never answered "
                f"the parent within its bounded read, so the transition it stands for was never "
                f"observed")

        prod = gs["produce"]
        if not prod.get("ok"):
            raise _dp_fail(
                f"seeding {topic!r} with {len(records)} records failed (stage "
                f"{prod.get('stage')!r}): errors={prod.get('errors')!r} "
                f"flush={prod.get('flush_error')!r}")
        acked = {(m["partition"], m["offset"]) for m in prod["metadata"]}
        assert acked == {(p, i) for p in range(_PARTITIONS) for i in range(_PER_PARTITION)}, (
            f"the broker acked coordinates {sorted(acked)!r}; an explicit-partition produce of "
            f"{_PER_PARTITION} records into each of {_PARTITIONS} fresh partitions must occupy "
            f"offsets 0-{_PER_PARTITION - 1} in every one of them")

        # ---- SyncGroup actually distributed the partitions ----
        # The `_split` reports, not `_joined`: the first member to join is briefly alone and owns
        # all four partitions until the group is Stable with two members.
        a0 = gs["A_split"]["assignment"]
        b0 = gs["B_split"]["assignment"]
        assert len(a0) == 2 and len(b0) == 2, (
            f"the two members were assigned {a0!r} and {b0!r}; four partitions between two members "
            f"must be two each, which is what SyncGroup exists to do")
        assert set(a0) | set(b0) == set(range(_PARTITIONS)), (
            f"the union of the assignments is {sorted(set(a0) | set(b0))!r}, so some partition was "
            f"assigned to nobody")
        assert not set(a0) & set(b0), (
            f"partitions {sorted(set(a0) & set(b0))!r} were assigned to BOTH members; a group "
            f"assignment is a partition of the partitions, not an overlap")
        # RangeAssignor's exact output.
        assert sorted([tuple(a0), tuple(b0)]) == [(0, 1), (2, 3)], (
            f"the split was {sorted([tuple(a0), tuple(b0)])!r}; RangeAssignor over 4 partitions and "
            f"2 members assigns CONTIGUOUS ranges [0,1] and [2,3]. Interleaved [0,2]/[1,3] is "
            f"RoundRobinAssignor, which is not the strategy either member proposed")
        gen0 = gs["A_split"]["generation"]
        assert isinstance(gen0, int) and gen0 >= 1, (
            f"the group generation at first join was {gen0!r}; the coordinator assigns a positive "
            f"generation id in its JoinGroup response")
        assert gs["B_split"]["generation"] == gen0, (
            f"the two members believe they are in generations {gen0!r} and "
            f"{gs['B_split']['generation']!r}; members of one stable group share one generation")
        two = gs["describe_two_members"]
        assert two.get("state") == "Stable", (
            f"DescribeGroups reported state {two.get('state')!r} for a group whose two members are "
            f"both assigned; the coordinator's own view must have converged to Stable")
        assert two.get("members") == 2, (
            f"DescribeGroups reported {two.get('members')!r} members while two consumers were "
            f"alive and assigned: {two!r}")
        assert two.get("protocol") == "range", (
            f"the coordinator recorded the group's assignment protocol as {two.get('protocol')!r}; "
            f"both members proposed only RangePartitionAssignor, whose protocol name is 'range', "
            f"and the coordinator picks the protocol from the members' own JoinGroup metadata")
        # The COORDINATOR's stored SyncGroup assignment, not the members' beliefs about it. A
        # coordinator that hands out assignments without recording them answers None here.
        coord = two.get("coordinator_assignments") or {}
        assert coord and all(v is not None for v in coord.values()), (
            f"the coordinator's own per-member assignment could not be read out of DescribeGroups: "
            f"{coord!r}; the raw member_assignment values were "
            f"{two.get('raw_member_assignments')!r}")
        assert sorted(coord.values()) == [[0, 1], [2, 3]], (
            f"DescribeGroups reports the coordinator's own per-member assignment as {coord!r}; the "
            f"SyncGroup assignment it distributed and stored must be the contiguous RangeAssignor "
            f"split [0,1] and [2,3]")
        assert {tuple(v) for v in coord.values()} == {tuple(a0), tuple(b0)}, (
            f"the coordinator recorded {coord!r} but the two members believe they hold {a0!r} and "
            f"{b0!r}; SyncGroup's whole job is that those two agree")
        assert gs["offsets_before_expiry"] == {
            f"{topic}:{p}": _COMMIT_THROUGH for p in range(_PARTITIONS)}, (
            f"the coordinator recorded {gs['offsets_before_expiry']!r} after each member committed "
            f"through {_COMMIT_THROUGH} on its own two partitions; every partition must read "
            f"{_COMMIT_THROUGH}")

        # ---- the expiry: an absence the broker had to notice on its own timer ----
        after = gs["describe_after_expiry"]
        assert after.get("members") == 1, (
            f"after the second member was frozen with SIGSTOP — no LeaveGroup, no close — "
            f"DescribeGroups still reports {after.get('members')!r} members after "
            f"{gs.get('expiry_seconds')!r}s against a {_SESSION_TIMEOUT_MS} ms session timeout. "
            f"States seen along the way: {gs.get('states_observed')!r}. A coordinator with no "
            f"session timer never evicts anyone")
        assert gs["B_frozen"]["generation"] == gen0, (
            f"the member that was frozen believed it was in generation "
            f"{gs['B_frozen']['generation']!r}, not the {gen0!r} it joined in")
        gen1 = gs["A_reassigned"]["generation"]
        assert gen1 > gen0, (
            f"the generation id after the eviction is {gen1!r} and was {gen0!r} before; a "
            f"rebalance must advance it, because the generation is what fences a member that "
            f"missed the transition")
        assert set(gs["A_reassigned"]["assignment"]) == set(range(_PARTITIONS)), (
            f"the surviving member was reassigned {gs['A_reassigned']['assignment']!r}; with the "
            f"only other member evicted it must own all {_PARTITIONS} partitions")
        reassigned = gs["describe_after_reassign"]
        assert reassigned.get("state") == "Stable", (
            f"once the survivor had rejoined, the coordinator's own state is "
            f"{reassigned.get('state')!r}; a group that finished a rebalance is Stable, and the "
            f"states seen along the way were {gs.get('states_observed')!r}")
        r_coord = reassigned.get("coordinator_assignments") or {}
        assert r_coord and all(v is not None for v in r_coord.values()), (
            f"the coordinator's per-member assignment after the eviction could not be read: "
            f"{r_coord!r} (raw {reassigned.get('raw_member_assignments')!r})")
        assert list(r_coord.values()) == [list(range(_PARTITIONS))], (
            f"the coordinator's stored assignment after the eviction is "
            f"{r_coord!r}; the one remaining member must be "
            f"recorded as owning all {_PARTITIONS} partitions")

        # ---- nothing redelivered from below the dead member's commit, nothing lost above it ----
        seen = gs["A_after"]["records"]
        dead = sorted(b0)
        dead_offsets = sorted(r["offset"] for r in seen if r["partition"] in dead)
        want_dead = sorted([o for _p in dead
                            for o in range(_COMMIT_THROUGH, _PER_PARTITION)])
        assert dead_offsets == want_dead, (
            f"on the evicted member's partitions {dead!r} the survivor read offsets "
            f"{dead_offsets!r}; it must read exactly {want_dead!r} — every record above the "
            f"committed offset {_COMMIT_THROUGH} exactly once, and not one below it. An offset "
            f"below {_COMMIT_THROUGH} is a redelivery; a missing one above it is data loss")
        for r in seen:
            got = _unb64(r["value"])
            want = expected.get((r["partition"], r["offset"]))
            assert got == want, (
                f"the record at ({r['partition']}, {r['offset']}) came back {got!r}; the producer "
                f"was acked {want!r} for that coordinate")
        assert gs["offsets_after_drain"] == {
            f"{topic}:{p}": _COMMIT_THROUGH for p in range(_PARTITIONS)}, (
            f"the coordinator's recorded offsets are {gs['offsets_after_drain']!r} after the "
            f"survivor read without committing; a read must not move a committed offset")

        # ---- the control: the coordinator is still live, not frozen in the survivor's favour ----
        with_c = gs["describe_with_control"]
        assert with_c.get("members") == 2, (
            f"a third consumer joined the group and DescribeGroups reports "
            f"{with_c.get('members')!r} members: {with_c!r}")
        gen2 = gs["C_joined"]["generation"]
        assert gen2 > gen1, (
            f"the generation after a new member joined is {gen2!r} and was {gen1!r}; every "
            f"membership change advances it")
        coord_c = with_c.get("coordinator_assignments") or {}
        assert coord_c and all(v is not None for v in coord_c.values()), (
            f"the coordinator's per-member assignment after the control join could not be read: "
            f"{coord_c!r} (raw {with_c.get('raw_member_assignments')!r})")
        assert sorted(coord_c.values()) == [[0, 1], [2, 3]], (
            f"after the third member joined, the coordinator's stored assignment is {coord_c!r}; "
            f"RangeAssignor must split the four partitions [0,1]/[2,3] between the two live members "
            f"again")
        assert sorted([tuple(gs["A_with_control"]["assignment"]),
                       tuple(gs["C_report"]["assignment"])]) == [(0, 1), (2, 3)], (
            f"the re-split between the survivor and the new member is "
            f"{sorted([tuple(gs['A_with_control']['assignment']), tuple(gs['C_report']['assignment'])])!r}; "
            f"RangeAssignor must produce [0,1] and [2,3] again")

        # ---- the refusal arm: the evicted member's stale-generation commit is fenced ----
        sc = gs["B_stale_commit"]
        assert sc.get("refused") is True, (
            f"the evicted member's OffsetCommit SUCCEEDED ({sc!r}) two generations after it was "
            f"removed from the group. Generation fencing is the only thing stopping a partitioned "
            f"member from overwriting the offsets of whoever took its partitions over")
        assert sc.get("cause_kafka_error") == "UNKNOWN_MEMBER_ID", (
            f"the stale commit was refused as {sc.get('type')!r} wrapping "
            f"{sc.get('cause_type')!r} / {sc.get('cause_kafka_error')!r} "
            f"errno={sc.get('cause_kafka_errno')!r}; a member the coordinator has already evicted "
            f"is not a member, so its OffsetCommit is refused UNKNOWN_MEMBER_ID. (kafka-python "
            f"3.0.10 wraps this in CommitFailedError, which carries no protocol code of its own — "
            f"the code is read off the wrapped cause)")
        assert sc.get("cause_kafka_errno") == 25, (
            f"the stale commit reported protocol errno {sc.get('cause_kafka_errno')!r}; "
            f"UNKNOWN_MEMBER_ID is 25, and a Python class name is not an error code")
        assert sc.get("attempted"), (
            "the evicted member attempted to commit nothing, so its refusal proves nothing")
        assert gs["offsets_after_stale_commit"] == {
            f"{topic}:{p}": _COMMIT_THROUGH for p in range(_PARTITIONS)}, (
            f"the coordinator's offsets are {gs['offsets_after_stale_commit']!r} after the evicted "
            f"member tried to commit {sc.get('attempted')!r}; the refused commit must have moved "
            f"nothing")
    finally:
        if up is not None:
            _teardown(ctx, up)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
