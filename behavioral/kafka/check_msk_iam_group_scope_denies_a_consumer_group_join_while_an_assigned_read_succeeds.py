"""msk-iam-group-scope-denies-a-consumer-group-join-while-an-assigned-read-succeeds."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "msk-iam-group-scope-denies-a-consumer-group-join-while-an-assigned-read-succeeds"
GROUP = 'native-dataplane'
SERVICES = ['kafka']

# MSK Serverless speaks SASL/IAM over TLS on 9098 and offers no other listener at all.
_IAM_PORT = 9098

_RIGHT_MECHANISM = "AWS_MSK_IAM"
_SASL_HANDSHAKE_API_KEY = 17
_API_VERSIONS_API_KEY = 18

# Three group-name prefixes, each granting a different slice of the group resource's actions.
# AlterGroup governs JoinGroup/SyncGroup/Heartbeat; DescribeGroup governs FindCoordinator and
# OffsetFetch, and FindCoordinator fires from every consumer with a group_id, even under assign().
_ALLOWED_PREFIX = "sim2real-allowed-"        # DescribeGroup + AlterGroup
_DESCRIBE_ONLY_PREFIX = "sim2real-describe-only-"  # DescribeGroup only, no AlterGroup
_DENIED_PREFIX = "sim2real-denied-"          # neither action

# Kafka protocol constant, not an account-varying limit: GROUP_AUTHORIZATION_FAILED.
_GROUP_AUTHORIZATION_FAILED = 30

_FN_TIMEOUT_S = 300

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real", "Value": "kafka-dataplane"},
]


# A native data-plane FAIL marker, so a failure message that interpolates errno text such as
# `Connection refused` is classified as a fidelity failure rather than an environment error.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


# Real MSK brokers resolve only to addresses inside the cluster's own VPC, so the ops run on the
# in-VPC runner with kafka-python, the client a customer uses: the SASL/IAM handshake, the record
# format and the consumer-group protocol are the real ones. The handler makes no assertions and
# never raises; every failure is a return value asserted on in this file.

_HANDLER_SRC = r'''"""The MSK data-plane ops, run in this process on the in-VPC runner.

They make no assertions and never raise: every failure is a return value asserted on in the check.
"""
import base64, socket, ssl, time, traceback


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


# ---- the hand-framed SASL prober -------------------------------------------------------------
#
# Hand-framed rather than driven through kafka-python, for three reasons that are the whole point
# of this op:
#
#   1. kafka-python REFUSES to build a client for a mechanism it has no implementation selected
#      for, and when it does build one it collapses every pre-auth failure into one exception
#      class with no protocol error code behind it. The error CODE is the assertion here.
#   2. SaslHandshake's response carries the broker's OWN list of enabled mechanisms. That list is
#      an independent read at the destination: the broker saying what it supports, not the AWS
#      control plane echoing what we configured.
#   3. The api version used is derived from the broker's ApiVersions answer, so nothing about the
#      exchange is pinned to a recording.


# ---- the real client ---------------------------------------------------------------------------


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
    from kafka.admin import KafkaAdminClient, NewTopic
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
                admin.create_topics([NewTopic(
                    name=topic, num_partitions=int(event.get("partitions", 1)),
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
        out["stage"] = "describe_topics"
        described = admin.describe_topics(topics=[topic])
        out["described"] = [
            {"name": t.get("name"), "error_code": t.get("error_code"),
             "n_partitions": len(t.get("partitions") or [])}
            for t in (described or [])]
        out["stage"] = "list_topics"
        out["topics"] = sorted(admin.list_topics())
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
    # acks='all', not the default: with acks=1 the leader appends and acks at once but the HIGH
    # WATERMARK does not advance until the replica has caught up, and a consumer may only read up to
    # the high watermark. An acks=1 produce followed by a fetch legitimately returns an offset and
    # ZERO readable records.
    kw["acks"] = "all"
    prod, out["connect_attempts"] = _retry(lambda: KafkaProducer(**kw), budget_s)
    try:
        out["stage"] = "send"
        futures = [prod.send(event["topic"], key=None, value=base64.b64decode(v))
                   for v in event["values"]]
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
                # A per-record failure is a RETURN VALUE, never a raise: an exception escaping the
                # op would lose the protocol error name.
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
    """Read the log with a named consumer group, either by SUBSCRIBING (which issues a JoinGroup and
    therefore needs kafka-cluster:AlterGroup on the group resource) or by ASSIGNING (which issues no
    JoinGroup at all). The two paths differ in nothing else, which is the whole experiment.

    Every failure is a RETURN VALUE carrying the Kafka protocol errno, never a raise: the errno is
    the assertion the caller makes, and an exception escaping the op would lose it.

    enable_auto_commit is FALSE. An auto-commit would issue an OffsetCommit against the group and
    turn an assign()-based read of a denied group into a second, different denial.
    """
    from kafka import KafkaConsumer, TopicPartition
    out = {"ok": False, "stage": "connect", "group_id": event.get("group_id"),
           "mode": "assign" if event.get("use_assign") else "subscribe"}
    kw = _conn(event)
    kw.update(auto_offset_reset="earliest", enable_auto_commit=False,
              consumer_timeout_ms=int(event.get("consumer_timeout_ms", 30000)))
    if event.get("group_id"):
        kw["group_id"] = event["group_id"]
    budget = min(budget_s, float(event.get("connect_budget_s", budget_s)))
    try:
        cons, out["connect_attempts"] = _retry(lambda: KafkaConsumer(**kw), budget)
    except Exception as exc:
        out["stage"] = "connect"
        out["failed"] = True
        out["error_class"] = type(exc).__name__
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
        out["kafka_errno"] = getattr(exc, "errno", None)
        out["kafka_error"] = getattr(exc, "message", None)
        return out
    try:
        topic = event["topic"]
        want = int(event.get("max_records", 100))
        recs = []

        def _drain(batch):
            """Accumulate every record a poll returned. EVERY poll must drain into `recs`,
            including the ones whose only purpose is to drive the group join: a poll whose return
            value is dropped silently CONSUMES those records and advances the position past them,
            which reads exactly like a broker that stored nothing."""
            for _tp, msgs in batch.items():
                for m in msgs:
                    if len(recs) >= want:
                        return
                    recs.append({
                        "partition": m.partition, "offset": m.offset,
                        # base64 so a NULL value and an EMPTY one stay distinguishable in transit.
                        "value": None if m.value is None else base64.b64encode(m.value).decode()})

        out["stage"] = "assign" if event.get("use_assign") else "subscribe"
        try:
            if event.get("use_assign"):
                parts = sorted(cons.partitions_for_topic(topic) or [])
                out["partitions"] = parts
                cons.assign([TopicPartition(topic, p) for p in parts])
                for tp in cons.assignment():
                    cons.seek_to_beginning(tp)
            else:
                cons.subscribe([topic])
                # Drive the subscription to an assignment before reporting anything, so an empty
                # result is a fact about the log rather than about a subscription never assigned.
                end = time.monotonic() + float(event.get("join_budget_s", 90))
                while not cons.assignment() and time.monotonic() < end:
                    _drain(cons.poll(timeout_ms=1000))
            out["assignment"] = sorted("%s:%d" % (tp.topic, tp.partition)
                                       for tp in cons.assignment())
        except Exception as exc:
            out["failed"] = True
            out["error_class"] = type(exc).__name__
            out["error"] = "%s: %s" % (type(exc).__name__, exc)
            out["kafka_errno"] = getattr(exc, "errno", None)
            out["kafka_error"] = getattr(exc, "message", None)
            return out
        out["stage"] = "poll"
        polls = 0
        deadline = time.monotonic() + float(event.get("poll_budget_s", 60))
        try:
            while len(recs) < want and time.monotonic() < deadline:
                polls += 1
                _drain(cons.poll(timeout_ms=2000, max_records=want - len(recs)))
        except Exception as exc:
            out["failed"] = True
            out["error_class"] = type(exc).__name__
            out["error"] = "%s: %s" % (type(exc).__name__, exc)
            out["kafka_errno"] = getattr(exc, "errno", None)
            out["kafka_error"] = getattr(exc, "message", None)
            out["polls"] = polls
            out["records"] = recs
            return out
        out["polls"] = polls
        out["records"] = recs
        try:
            ends = cons.end_offsets([TopicPartition(topic, p)
                                     for p in sorted(cons.partitions_for_topic(topic) or [])])
            out["end_offsets"] = {"%d" % tp.partition: o for tp, o in ends.items()}
        except Exception as exc:
            out["end_offsets_error"] = "%s: %s" % (type(exc).__name__, exc)
        out["ok"] = True
        out["stage"] = None
    finally:
        try:
            cons.close()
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
        fn = {"admin": _admin, "produce": _produce, "consume": _consume}.get(op)
        if fn is not None:
            return fn(event, budget)
        return {"ok": False, "stage": "dispatch", "error": "unknown op %r" % (op,)}
    except Exception as exc:
        return {"ok": False, "stage": "handler", "type": type(exc).__name__,
                "error": "%s: %s" % (type(exc).__name__, exc),
                "traceback": traceback.format_exc()[-1500:]}
'''


def _dp_fail(msg: str) -> AssertionError:
    """The native data-plane assertion failure, prefixed with DATAPLANE_MARKER. Returned rather
    than raised so a call site keeps its `from exc` chaining."""
    return AssertionError(f"{DATAPLANE_MARKER}: {msg}")


def _never_ready(msg: str):
    """A resource accepted but never ready; returned so a call site keeps ``from exc`` chaining."""
    return AssertionError(msg)


def _code_of(exc: ClientError) -> str:
    """The error code with its modelled Exception/Fault suffix stripped. EVERY comparison against
    this must use the BASE form: `NotFoundException` arrives here as `NotFound`."""
    code = exc.response.get("Error", {}).get("Code") or ""
    for suffix in ("Exception", "Fault"):
        if code.endswith(suffix) and len(code) > len(suffix):
            return code[: -len(suffix)]
    return code


def _paginate(client, op: str, key: str, **kwargs):
    """Every page of `op`, flattened on `key`, so other resources in the account cannot push ours
    off the first page."""
    try:
        pager = client.get_paginator(op)
    except Exception:  # noqa: BLE001 — no paginator modeled; fall back to one call
        return getattr(client, op)(**kwargs).get(key, [])
    out = []
    for page in pager.paginate(**kwargs):
        out.extend(page.get(key, []))
    return out


def _poll(probe, predicate, *, timeout_s: float, interval_s: float):
    """Poll `probe` until `predicate`. Returns the last observation, or None on timeout — returns
    rather than raises so the caller decides the verdict, which differs by target for every wait
    here (see _never_ready)."""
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


def _exec_role(ctx, iam, region: str, account: str) -> str:
    """A role this account's principals assume, that can authenticate to MSK over IAM and read every
    topic, authorized for consumer groups prefixed `_ALLOWED_PREFIX` (both group actions) or
    `_DESCRIBE_ONLY_PREFIX` (DescribeGroup only) and no others.

    Cluster and topic statements stay account-scoped because the role exists before the cluster.
    """
    name = ctx.unique_name("sim2real-behav-kdp-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
         "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Description="sim2real kafka group-scoped client identity",
                          Tags=_MANAGED_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    base = f"arn:aws:kafka:{region}:{account}"
    iam.put_role_policy(RoleName=name, PolicyName="msk-iam-dataplane", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow",
             "Action": ["kafka-cluster:Connect", "kafka-cluster:DescribeCluster",
                        "kafka-cluster:DescribeClusterDynamicConfiguration"],
             "Resource": f"{base}:cluster/*/*"},
            {"Effect": "Allow",
             "Action": ["kafka-cluster:CreateTopic", "kafka-cluster:DeleteTopic",
                        "kafka-cluster:DescribeTopic", "kafka-cluster:AlterTopic",
                        "kafka-cluster:DescribeTopicDynamicConfiguration",
                        "kafka-cluster:WriteData", "kafka-cluster:ReadData"],
             "Resource": f"{base}:topic/*/*/*"},
            # THE SUBJECT: two independently-scoped group statements.
            {"Effect": "Allow",
             "Action": ["kafka-cluster:DescribeGroup", "kafka-cluster:AlterGroup"],
             "Resource": f"{base}:group/*/*/{_ALLOWED_PREFIX}*"},
            {"Effect": "Allow",
             "Action": ["kafka-cluster:DescribeGroup"],
             "Resource": f"{base}:group/*/*/{_DESCRIBE_ONLY_PREFIX}*"},
        ]}))
    return arn


def _scoped_kafka(ctx, role_arn: str):
    """A kafka client signing as a session of ``role_arn``; AssumeRole is retried through the new
    role's propagation, which IAM reports no state for."""
    sts = ctx.client("sts")
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(1.0, min(120.0, left - 5.0)))
    while True:
        try:
            cr = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-group-scope")["Credentials"]
            break
        except ClientError as exc:
            if _code_of(exc) not in ("AccessDenied", "InvalidClientTokenId") or time.monotonic() >= deadline:
                raise
            time.sleep(2)
    return ctx.client("kafka", creds={"aws_access_key_id": cr["AccessKeyId"],
                                      "aws_secret_access_key": cr["SecretAccessKey"],
                                      "aws_session_token": cr["SessionToken"]})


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

    Serverless reaches ACTIVE in minutes rather than the 15-30 a provisioned cluster takes, and is
    IAM-only, so the authorization below is real cluster behaviour.
    """
    name = ctx.unique_name("sim2real-behav-kdp-")
    arn = msk.create_cluster_v2(
        ClusterName=name,
        Serverless={"VpcConfigs": [{"SubnetIds": net["subnet_ids"],
                                    "SecurityGroupIds": [net["sg_id"]]}],
                    "ClientAuthentication": {"Sasl": {"Iam": {"Enabled": True}}}},
        Tags={t["Key"]: t["Value"] for t in _MANAGED_TAGS})["ClusterArn"]
    # Registered before the ACTIVE poll: this is the only billable resource, and a poll that times
    # out or an assert that fires must not strand it.
    ctx.on_cleanup(lambda: _delete_cluster(msk, arn))
    return arn


#: How long teardown waits for a deleted cluster to be gone: its ENIs hold the security group,
#: whose delete follows, until then.
_CLUSTER_GONE_S = 1100


def _delete_cluster(msk, arn: str) -> None:
    """DeleteCluster, then wait until the cluster is gone, since a refused delete in
    cleanup would otherwise leak a billable cluster unnoticed."""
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
            f"DeleteCluster for {arn} was accepted but the cluster was not gone "
            f"within the bounded wait; still {_state()!r}")


def _routed(ctx, bootstrap: str, port: int | None = None) -> str:
    """The bootstrap string with each broker routed through ctx.endpoint_host, at ``port`` when
    given; the in-VPC probe connects only to what this returns."""
    pairs = (b.rpartition(":")[::2] for b in bootstrap.split(","))
    return ",".join("%s:%d" % ctx.endpoint_host(h, port or int(p)) for h, p in pairs)


def _bootstrap(msk, arn: str) -> str:
    """The SASL/IAM bootstrap string, polled: GetBootstrapBrokers can answer before the endpoint is
    published even on a cluster that already reports ACTIVE."""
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
                  f"{tcp.get('target')!r} tls={tcp.get('tls_version')!r}")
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
                                      "sasl_mechanism": _RIGHT_MECHANISM})
        if last.get("serving"):
            print(f"[check] broker served the Kafka admin protocol at "
                  f"t+{time.monotonic() - t0:.0f}s after ACTIVE")
            return dict(tcp, **{"kafka_ready": last})
        time.sleep(2)
    raise _dp_fail(
        f"{bootstrap} accepted TCP but never served a Kafka metadata request over "
        f"SASL/{_RIGHT_MECHANISM} within {time.monotonic() - t0:.0f}s of the cluster reporting "
        f"ACTIVE, from inside its own VPC. A socket that accepts and a broker that answers are "
        f"different things and this is the second. Last attempt: {last!r}")


def _bring_up(ctx):
    """Create the group-scoped client and the cluster in the run's private network, and wait until
    the cluster's endpoint serves Kafka.

    Returns (scoped, msk, cluster_arn, bootstrap), where ``scoped`` signs as the group-scoped role.
    """
    ec2, iam, msk = ctx.client("ec2"), ctx.client("iam"), ctx.client("kafka")
    net = _network(ctx, ec2)
    account = ctx.client("sts").get_caller_identity()["Account"]
    scoped = _scoped_kafka(ctx, _exec_role(ctx, iam, ctx.region, account))

    cluster_arn = _create_serverless_cluster(ctx, msk, net)
    desc = _poll(lambda: msk.describe_cluster_v2(ClusterArn=cluster_arn)["ClusterInfo"],
                 lambda d: d["State"] in ("ACTIVE", "FAILED"),
                 timeout_s=900, interval_s=15)
    if desc is None:
        raise _never_ready(
            f"{cluster_arn} never left CREATING within the bounded wait; last state was "
            f"{msk.describe_cluster_v2(ClusterArn=cluster_arn)['ClusterInfo']['State']!r}")
    assert desc["State"] == "ACTIVE", (
        f"cluster {cluster_arn} is {desc['State']!r}, expected 'ACTIVE': {desc.get('StateInfo')!r}")

    bootstrap = _bootstrap(msk, cluster_arn)
    assert bootstrap and all(e.rpartition(":")[2].isdigit() for e in bootstrap.split(",")), (
        f"BootstrapBrokerStringSaslIam was {bootstrap!r}, which is not a list of host:port "
        f"brokers, so no IAM-authenticated client can connect")
    bootstrap = _routed(ctx, bootstrap)
    ready = _await_data_plane(ctx, bootstrap)
    # The listener speaks TLS; the broker's identity is not verified. The barrier's Kafka metadata
    # fetch is what proves a broker answers.
    assert ready.get("tls_version"), (
        f"the endpoint that accepted the connection did not complete a TLS handshake "
        f"(error {ready.get('tls_error')!r})")
    return scoped, msk, cluster_arn, bootstrap


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _unb64(s):
    return None if s is None else base64.b64decode(s)


def _create_topic(ctx, base, *, partitions=1):
    """Create the topic through the native AdminClient and assert the broker really lists it."""
    admin = _invoke(ctx, dict(base, op="admin", partitions=partitions))
    if not admin.get("ok"):
        raise _dp_fail(
            f"the AdminClient could not create {base['topic']!r} over SASL/{_RIGHT_MECHANISM} on "
            f"{base['bootstrap']!r} (stage {admin.get('stage')!r}): {admin.get('error')!r}; "
            f"connect attempts {admin.get('connect_attempts')!r}")
    described = admin.get("described") or []
    assert len(described) == 1 and described[0].get("error_code") == 0, (
        f"CreateTopics reported success for {base['topic']!r} but the broker's own describe_topics "
        f"returned {described!r}; expected exactly one entry with error_code 0")
    return admin


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private",
      "plane:data")
def run(ctx) -> None:
    """MSK IAM gates JoinGroup on kafka-cluster:AlterGroup and FindCoordinator on DescribeGroup: a
    denied group id fails both subscribe() and assign() with GROUP_AUTHORIZATION_FAILED, while a
    DescribeGroup-only id lets assign() read but not subscribe(); restoring the name lets it join.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/iam-access-control.html
    """
    scoped, _msk, _arn, bootstrap = _bring_up(ctx)

    def scoped_op(payload):
        # Every data-plane op signs as the group-scoped role, whose group statements are the subject.
        return _invoke(ctx, payload, kafka=scoped)
    topic = ctx.unique_name("sim2real-behav-kdp-grp-")
    base = {"bootstrap": bootstrap, "topic": topic, "security_protocol": "SASL_SSL",
            "sasl_mechanism": _RIGHT_MECHANISM}
    _create_topic(ctx, base, partitions=1)

    # A value carrying a NUL and a 0xff byte: an emulator that round-trips through a text codec
    # mangles exactly these and a plain ASCII payload would not notice.
    value = b"sim2real-group-scope-\x00\xff-payload"
    prod = scoped_op(dict(base, op="produce", values=[_b64(value)]))
    if not prod.get("ok"):
        raise _dp_fail(
            f"producing one record to {topic!r} failed (stage {prod.get('stage')!r}): "
            f"errors={prod.get('errors')!r} flush={prod.get('flush_error')!r}")
    produced_offset = prod["metadata"][0]["offset"]

    allowed_a = ctx.unique_name(_ALLOWED_PREFIX)
    allowed_b = ctx.unique_name(_ALLOWED_PREFIX)
    denied = ctx.unique_name(_DENIED_PREFIX)

    # ---- 1. positive control: an AUTHORIZED group id joins and reads -------------------------
    ok = scoped_op(dict(base, op="consume", group_id=allowed_a, max_records=2,
                                    poll_budget_s=60, join_budget_s=90))
    if not ok.get("ok"):
        raise _dp_fail(
            f"the positive control failed: a consumer whose group id {allowed_a!r} IS covered by "
            f"the scoped role's kafka-cluster:AlterGroup statement could not read {topic!r} "
            f"(stage {ok.get('stage')!r}): {ok.get('error')!r} errno={ok.get('kafka_errno')!r}. "
            f"Without this leg the denial below cannot be told from a role that authorizes nothing")
    assert ok.get("assignment"), (
        f"the authorized consumer {allowed_a!r} never reached a partition assignment for {topic!r} "
        f"within the join budget; it reported {ok!r}")
    ok_records = ok.get("records") or []
    assert len(ok_records) == 1, (
        f"the authorized consumer read {len(ok_records)!r} records from a topic with exactly one "
        f"produce: {[(r['partition'], r['offset']) for r in ok_records]!r}")
    assert _unb64(ok_records[0]["value"]) == value, (
        f"the authorized consumer read {_unb64(ok_records[0]['value'])!r}, produced {value!r}")
    assert ok_records[0]["offset"] == produced_offset, (
        f"the producer was told offset {produced_offset!r}, the authorized consumer read "
        f"{ok_records[0]['offset']!r}")

    # ---- 2+3. break exactly one thing: the group NAME ----------------------------------------
    # connect_budget_s caps the retry loop so a denial is not retried for the whole budget.
    refused = scoped_op(dict(base, op="consume", group_id=denied, max_records=2,
                                         poll_budget_s=20, join_budget_s=45, connect_budget_s=30))
    assert refused.get("failed") or not (refused.get("records") or []), (
        f"a consumer subscribing with group id {denied!r} — which the scoped role's policy does "
        f"NOT cover — joined and read {len(refused.get('records') or [])!r} records: {refused!r}. "
        f"The authorized twin {allowed_a!r} succeeded in the same run, so this is a target that "
        f"does not evaluate the group resource at all")
    assert refused.get("kafka_errno") == _GROUP_AUTHORIZATION_FAILED, (
        f"the refused JoinGroup for {denied!r} reported Kafka errno "
        f"{refused.get('kafka_errno')!r} ({refused.get('error_class')!r}: "
        f"{str(refused.get('error'))[:160]}), expected {_GROUP_AUTHORIZATION_FAILED} "
        f"(GROUP_AUTHORIZATION_FAILED). A different code means the request was refused for a "
        f"different reason and this check observed that instead")
    print(f"[check] subscribe with {denied!r} refused: errno={refused.get('kafka_errno')!r} "
          f"{refused.get('error_class')!r}")

    # ---- 4. effect absent: the log was not consumed, read by an INDEPENDENT group ------------
    assert not (refused.get("records") or []), (
        f"the refused consumer still returned records: {refused.get('records')!r}")
    witness = scoped_op(dict(base, op="consume", group_id=allowed_b, max_records=2,
                                         poll_budget_s=60, join_budget_s=90))
    if not witness.get("ok"):
        raise _dp_fail(
            f"the effect-absent read with a fresh authorized group {allowed_b!r} failed "
            f"(stage {witness.get('stage')!r}): {witness.get('error')!r}")
    w_records = witness.get("records") or []
    assert len(w_records) == 1 and _unb64(w_records[0]["value"]) == value, (
        f"a fresh authorized group reading from earliest found {len(w_records)!r} records "
        f"{[(r['offset']) for r in w_records]!r}; the one produced record must still be there")
    assert witness.get("end_offsets") == {"0": 1}, (
        f"the broker reports end offsets {witness.get('end_offsets')!r} for a single-partition "
        f"topic with exactly one produce; expected {{'0': 1}}")

    # ---- the contrast, part 1: assign() is NOT a blanket bypass -------------------------------
    # A consumer's first poll() calls FindCoordinator for its group_id unconditionally — whether it
    # goes on to subscribe() or assign() — so the fully-DENIED id (neither action) must fail under
    # assign() too, refused at FindCoordinator rather than JoinGroup.
    no_perm_assigned = scoped_op(dict(base, op="consume", group_id=denied,
                                                  use_assign=True, max_records=2,
                                                  poll_budget_s=20, connect_budget_s=30))
    assert no_perm_assigned.get("failed") or not (no_perm_assigned.get("records") or []), (
        f"a consumer using assign() with group id {denied!r} — covered by NEITHER group action — "
        f"joined and read {len(no_perm_assigned.get('records') or [])!r} records: "
        f"{no_perm_assigned!r}. assign() issues no JoinGroup, but its first poll() still calls "
        f"FindCoordinator for the group id, and this target let that through with no permission at "
        f"all, which is not what MSK does")
    assert no_perm_assigned.get("kafka_errno") == _GROUP_AUTHORIZATION_FAILED, (
        f"assign() with the fully-denied group id {denied!r} failed with errno "
        f"{no_perm_assigned.get('kafka_errno')!r} ({no_perm_assigned.get('error_class')!r}: "
        f"{str(no_perm_assigned.get('error'))[:160]}), expected {_GROUP_AUTHORIZATION_FAILED} — the "
        f"same GROUP_AUTHORIZATION_FAILED subscribe() itself reported above")
    print(f"[check] assign() with the fully-denied group id {denied!r} ALSO refused: "
          f"errno={no_perm_assigned.get('kafka_errno')!r} — assign() is not a blanket bypass")

    # ---- the contrast, part 2: DescribeGroup alone is the real split ---------------------------
    # assign() with a DescribeGroup-only id succeeds (FindCoordinator is now authorized, and no
    # JoinGroup ever fires to need AlterGroup); subscribe() with the SAME id still fails, at
    # JoinGroup specifically, because DescribeGroup does not substitute for AlterGroup.
    describe_only = ctx.unique_name(_DESCRIBE_ONLY_PREFIX)
    assigned = scoped_op(dict(base, op="consume", group_id=describe_only,
                                          use_assign=True, max_records=2, poll_budget_s=60))
    if not assigned.get("ok"):
        raise _dp_fail(
            f"reading {topic!r} with group id {describe_only!r} through assign() — authorized for "
            f"kafka-cluster:DescribeGroup only, no AlterGroup — FAILED "
            f"(stage {assigned.get('stage')!r}): {assigned.get('error')!r} "
            f"errno={assigned.get('kafka_errno')!r}. assign() issues no JoinGroup, so it should "
            f"need nothing beyond the DescribeGroup that lets it find the coordinator")
    a_records = assigned.get("records") or []
    assert len(a_records) == 1 and _unb64(a_records[0]["value"]) == value, (
        f"the assign()-based read of the describe-only group id returned {len(a_records)!r} "
        f"records {[(r['offset']) for r in a_records]!r}; expected the one produced record")
    print(f"[check] assign() with DescribeGroup-only group id {describe_only!r} read offset "
          f"{a_records[0]['offset']!r} — DescribeGroup alone is enough when no JoinGroup fires")

    describe_only_subscribe = scoped_op(dict(
        base, op="consume", group_id=describe_only, max_records=2, poll_budget_s=20,
        join_budget_s=45, connect_budget_s=30))
    assert (describe_only_subscribe.get("failed")
            or not (describe_only_subscribe.get("records") or [])), (
        f"a consumer SUBSCRIBING with the describe-only group id {describe_only!r} — covered for "
        f"DescribeGroup but NOT AlterGroup — joined and read "
        f"{len(describe_only_subscribe.get('records') or [])!r} records: "
        f"{describe_only_subscribe!r}. If DescribeGroup let JoinGroup through, the group "
        f"resource's two actions would not be independently meaningful")
    assert describe_only_subscribe.get("kafka_errno") == _GROUP_AUTHORIZATION_FAILED, (
        f"subscribe() with the describe-only group id {describe_only!r} failed with errno "
        f"{describe_only_subscribe.get('kafka_errno')!r} "
        f"({describe_only_subscribe.get('error_class')!r}: "
        f"{str(describe_only_subscribe.get('error'))[:160]}), expected "
        f"{_GROUP_AUTHORIZATION_FAILED} (GROUP_AUTHORIZATION_FAILED) — JoinGroup specifically needs "
        f"AlterGroup, which this group id does not have")
    print(f"[check] subscribe() with the SAME describe-only group id {describe_only!r} refused at "
          f"JoinGroup: errno={describe_only_subscribe.get('kafka_errno')!r} — DescribeGroup does "
          f"not substitute for AlterGroup")

    # ---- 5+6. restore an authorized name and demand the IDENTICAL subscribe succeed ----------
    restored = scoped_op(dict(base, op="consume", group_id=allowed_a, max_records=2,
                                          poll_budget_s=60, join_budget_s=90))
    if not restored.get("ok"):
        raise _dp_fail(
            f"after restoring the group id to the authorized {allowed_a!r}, the IDENTICAL "
            f"subscribe failed (stage {restored.get('stage')!r}): {restored.get('error')!r}. "
            f"Without this leg the refusal above is indistinguishable from a broker that refuses "
            f"every JoinGroup")
    assert restored.get("assignment"), (
        f"the restored authorized consumer {allowed_a!r} reached no assignment: {restored!r}")
    r_records = restored.get("records") or []
    assert len(r_records) == 1 and _unb64(r_records[0]["value"]) == value, (
        f"the restored authorized consumer read {len(r_records)!r} records; expected the one "
        f"produced record back byte-identically")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
