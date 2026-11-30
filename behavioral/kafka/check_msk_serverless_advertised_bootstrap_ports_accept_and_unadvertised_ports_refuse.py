"""msk-serverless-advertised-bootstrap-ports-accept-and-unadvertised-ports-refuse."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "msk-serverless-advertised-bootstrap-ports-accept-and-unadvertised-ports-refuse"
GROUP = 'native-dataplane'
SERVICES = ['kafka']

# MSK Serverless speaks SASL/IAM over TLS on 9098 and offers no other listener at all.
_IAM_PORT = 9098

_RIGHT_MECHANISM = "AWS_MSK_IAM"
_SASL_HANDSHAKE_API_KEY = 17

# GetBootstrapBrokers response key -> the private-access port MSK documents for that listener.
# Used in ONE direction only, and only as an offset from the port actually advertised: a key MSK
# did NOT publish must have nothing listening at its documented distance from the advertised
# listener on the same host. It is never read as a claim about which port MSK would choose.
_PORT_FOR_KEY = {
    "BootstrapBrokerString": 9092,
    "BootstrapBrokerStringTls": 9094,
    "BootstrapBrokerStringSaslScram": 9096,
    "BootstrapBrokerStringSaslIam": _IAM_PORT,
}

_FN_TIMEOUT_S = 300

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real", "Value": "kafka-dataplane"},
]


# A native data-plane fidelity-failure marker, distinguished from a connection-error or
# not-implemented classification even though the failure messages below interpolate errno text and
# `Connection refused` / `timed out` could otherwise be mistaken for one.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


# Real MSK brokers resolve only to addresses inside the cluster's own VPC, so the ops run on the
# in-VPC runner with kafka-python, the client a customer uses: the SASL/IAM handshake, the record
# format and the consumer-group protocol are the real ones. The handler makes no assertions and
# never raises; every failure is a return value asserted on in this file.

_HANDLER_SRC = r'''"""The MSK data-plane ops, run in this process on the in-VPC runner.

They make no assertions and never raise: every failure is a return value asserted on in the check.
"""
import socket, ssl, struct, time, traceback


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

    `port` overrides the port carried in the bootstrap string, so the SAME host can be probed on a
    listener the control plane did not advertise. The host is never overridden: probing a different
    host would test DNS, not the listener surface.
    """
    host, port = _first_broker(event["bootstrap"])
    if event.get("port"):
        port = int(event["port"])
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


def _frame(api_key, api_version, correlation_id, body, client_id="sim2real-sasl-probe"):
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


def _response(sock, deadline):
    """One response: INT32 length, response header v0 (correlation id), then the body bytes."""
    (size,) = struct.unpack(">i", _read_exactly(sock, 4, deadline))
    assert 0 < size <= 8 << 20, "implausible response size %r" % (size,)
    payload = _read_exactly(sock, size, deadline)
    (corr,) = struct.unpack(">i", payload[:4])
    return corr, payload[4:]


def _kstring(buf, off):
    (n,) = struct.unpack_from(">h", buf, off)
    off += 2
    if n < 0:
        return None, off
    return buf[off:off + n].decode("utf-8", "replace"), off + n


def _sasl_probe(event):
    """Ask the broker, over TLS and BEFORE authenticating, which SASL mechanisms it enables and
    what it answers when offered `mechanism`.

    Returns raw fields only; every assertion lives in the check.
    """
    host, port = _first_broker(event["bootstrap"])
    mechanism = event["mechanism"]
    deadline = time.monotonic() + float(event.get("timeout_s", 30))
    out = {"ok": False, "stage": "connect", "target": "%s:%s" % (host, port),
           "mechanism": mechanism}
    try:
        raw = socket.create_connection((host, port), timeout=15)
    except Exception as exc:
        out["error"] = "%s: errno=%s %s" % (type(exc).__name__, getattr(exc, "errno", None), exc)
        return out
    try:
        sock = _tls_context().wrap_socket(raw, server_hostname=host)
    except Exception as exc:
        out["stage"] = "tls"
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
        try:
            raw.close()
        except Exception:
            pass
        return out
    try:
        # ApiVersions v0 has an empty body and every Kafka broker answers it unauthenticated. The
        # SaslHandshake version below comes out of THIS answer rather than being pinned. Api key 18
        # is the Kafka wire-protocol constant for ApiVersions -- fixed by the protocol, not by AWS
        # -- and is inlined here because this string is compiled as a module of its own and
        # cannot see any name defined in the check module.
        out["stage"] = "api_versions"
        sock.sendall(_frame(18, 0, 1, b""))
        corr, body = _response(sock, deadline)
        out["api_versions_correlation"] = corr
        (err, count) = struct.unpack_from(">hi", body, 0)
        out["api_versions_error_code"] = err
        off, versions = 6, {}
        for _ in range(max(0, count)):
            key, lo, hi = struct.unpack_from(">hhh", body, off)
            off += 6
            versions[key] = [lo, hi]
        out["sasl_handshake_versions"] = versions.get(event["sasl_handshake_api_key"])
        lo, hi = versions.get(event["sasl_handshake_api_key"], [0, 0])
        use = 1 if hi >= 1 else 0
        out["sasl_handshake_version_used"] = use

        out["stage"] = "sasl_handshake"
        mech = mechanism.encode()
        sock.sendall(_frame(event["sasl_handshake_api_key"], use, 2,
                            struct.pack(">h", len(mech)) + mech))
        corr, body = _response(sock, deadline)
        out["handshake_correlation"] = corr
        (code,) = struct.unpack_from(">h", body, 0)
        out["error_code"] = code
        if use >= 1:
            (n,) = struct.unpack_from(">i", body, 2)
            off, mechs = 6, []
            for _ in range(max(0, n)):
                m, off = _kstring(body, off)
                mechs.append(m)
            out["enabled_mechanisms"] = mechs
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
        if op == "sasl_probe":
            return _sasl_probe(event)
        if op == "admin":
            return _admin(event, budget)
        return {"ok": False, "stage": "dispatch", "error": "unknown op %r" % (op,)}
    except Exception as exc:
        return {"ok": False, "stage": "handler", "type": type(exc).__name__,
                "error": "%s: %s" % (type(exc).__name__, exc),
                "traceback": traceback.format_exc()[-1500:]}
'''


# ===== helpers (self-contained) =================================================================


def _dp_fail(msg: str) -> AssertionError:
    """The data-plane fidelity failure. Returned rather than raised so a call site keeps its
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
    """An MSK SERVERLESS cluster with SASL/IAM, and its delete registered before anything else.

    Serverless rather than provisioned: a provisioned cluster takes 15-30 minutes to reach ACTIVE
    and consumes the whole budget, while Serverless reaches it in minutes. Serverless is also
    IAM-ONLY, which is precisely what makes it the right subject here: the cluster genuinely does
    not offer SASL/SCRAM, so the refusal below is real behaviour and not a configuration we
    invented.
    """
    name = ctx.unique_name("sim2real-behav-kdp-")
    arn = msk.create_cluster_v2(
        ClusterName=name,
        Serverless={"VpcConfigs": [{"SubnetIds": net["subnet_ids"],
                                    "SecurityGroupIds": [net["sg_id"]]}],
                    "ClientAuthentication": {"Sasl": {"Iam": {"Enabled": True}}}},
        Tags={t["Key"]: t["Value"] for t in _MANAGED_TAGS})["ClusterArn"]
    # Registered IMMEDIATELY, before the ACTIVE poll: this is the only billable thing the check
    # creates, and a poll that times out or an assert that fires must not strand it.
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
            f"DeleteCluster on {arn} was accepted but the cluster was not gone "
            f"within the bounded wait; last state {_state()!r} — this is a leaked billable cluster")


def _routed(ctx, bootstrap: str, port: int | None = None) -> str:
    """The bootstrap string with each broker routed through ctx.endpoint_host (SimParity
    CONTRACT.md), at ``port`` when given; the in-VPC probe connects only to what this returns."""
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
        # fixed-wait: each attempt carries a 10s TCP timeout, so a shorter outer interval would
        # only overlap attempts without probing any sooner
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
                                      "sasl_mechanism": _RIGHT_MECHANISM})
        if last.get("serving"):
            print(f"[check] broker served the Kafka admin protocol at "
                  f"t+{time.monotonic() - t0:.0f}s after ACTIVE")
            return dict(tcp, **{"kafka_ready": last})
        # fixed-wait: each attempt drives a real KafkaAdminClient connect, so a shorter outer
        # interval would only overlap attempts without probing sooner
        time.sleep(15)
    raise _dp_fail(
        f"{bootstrap} accepted TCP but never served a Kafka metadata request over "
        f"SASL/{_RIGHT_MECHANISM} within {time.monotonic() - t0:.0f}s of the cluster reporting "
        f"ACTIVE, from inside its own VPC. A socket that accepts and a broker that answers are "
        f"different things and this is the second. Last attempt: {last!r}")


def _probe_ports(bootstrap):
    """Each listener's port, at its documented offset from the advertised SASL/IAM port."""
    open_port = int(bootstrap.split(",")[0].rpartition(":")[2])
    return {key: open_port + port - _PORT_FOR_KEY["BootstrapBrokerStringSaslIam"]
            for key, port in _PORT_FOR_KEY.items()}


def _bring_up(ctx):
    """Create the cluster in the run's private network and wait until its endpoint serves Kafka.

    Returns (msk, cluster_arn, bootstrap).
    """
    ec2, msk = ctx.client("ec2"), ctx.client("kafka")
    # Every probed port admits the runner before anything is probed, so a refusal is the broker's
    # and not the security group's.
    net = _network(ctx, ec2, ports=tuple(sorted(set(_PORT_FOR_KEY.values()))))

    cluster_arn = _create_serverless_cluster(ctx, msk, net)
    desc = _poll(lambda: msk.describe_cluster_v2(ClusterArn=cluster_arn)["ClusterInfo"],
                 lambda d: d["State"] in ("ACTIVE", "FAILED"),
                 timeout_s=900, interval_s=15)
    if desc is None:
        raise AssertionError(
            f"{cluster_arn} never left CREATING within the bounded wait; last state was "
            f"{msk.describe_cluster_v2(ClusterArn=cluster_arn)['ClusterInfo']['State']!r}")
    assert desc["State"] == "ACTIVE", (
        f"cluster {cluster_arn} is {desc['State']!r}, expected 'ACTIVE': {desc.get('StateInfo')!r}")

    bootstrap = _bootstrap(msk, cluster_arn)
    assert bootstrap and all(e.rpartition(":")[2].isdigit() for e in bootstrap.split(",")), (
        f"BootstrapBrokerStringSaslIam was {bootstrap!r}, which is not a list of host:port "
        f"brokers, so no IAM-authenticated client can connect")
    # The probed ports are derived from the advertised one; admit any that the fixed set above
    # does not already cover, still before anything is probed.
    probed = set(_probe_ports(bootstrap).values())
    extra = sorted(probed - set(_PORT_FOR_KEY.values()))
    if extra:
        ec2.authorize_security_group_ingress(
            GroupId=net["sg_id"], IpPermissions=[ctx.private_ingress(port) for port in extra])
    ready = _await_data_plane(ctx, _routed(ctx, bootstrap))
    # The listener speaks TLS; the broker's identity is not verified (SimParity CONTRACT.md,
    # Artifact TLS). The barrier's Kafka metadata fetch is what proves a broker answers.
    assert ready.get("tls_version"), (
        f"the endpoint that accepted the connection did not complete a TLS handshake "
        f"(error {ready.get('tls_error')!r})")
    return msk, cluster_arn, bootstrap


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """Every listener GetBootstrapBrokers advertises accepts a connection and serves the pre-auth
    Kafka protocol, and every listener it does NOT advertise has nothing listening — all probed on
    the same host, from inside the VPC, so the control plane's claim is checked against the socket.
    """
    msk, cluster_arn, bootstrap = _bring_up(ctx)
    # An independent read of the whole endpoint set, issued through GetBootstrapBrokers rather than
    # through the DescribeClusterV2 that _bring_up already used.
    resp = msk.get_bootstrap_brokers(ClusterArn=cluster_arn)
    advertised = {k for k in _PORT_FOR_KEY if resp.get(k)}
    # DERIVED from what this check configured, not from a recording: Serverless was created with
    # ClientAuthentication.Sasl.Iam and nothing else, so exactly one listener may be published. This
    # is also what keeps the refuse leg below from being vacuous.
    assert advertised == {"BootstrapBrokerStringSaslIam"}, (
        f"a Serverless cluster created with ClientAuthentication Sasl.Iam only advertised "
        f"{sorted(advertised)!r}; expected exactly ['BootstrapBrokerStringSaslIam']. Populated "
        f"keys: {sorted(k for k in resp if k.startswith('Bootstrap') and resp[k])!r}")
    absent = sorted(set(_PORT_FOR_KEY) - advertised)
    assert absent, (
        f"every modelled Bootstrap* key was populated ({sorted(advertised)!r}), so there is no "
        f"unadvertised listener to probe and this check would assert nothing")

    # ---- the advertised listener accepts, and an MSK broker is behind it ----------------------
    accepted = _invoke(ctx, {"op": "tcp_ready", "bootstrap": _routed(ctx, bootstrap),
                                      "timeout_s": 10})
    assert accepted.get("connected"), (
        f"the ADVERTISED endpoint {accepted.get('target')!r} did not accept a connection from "
        f"inside its own VPC, {accepted.get('seconds')!r}s after the readiness barrier had already "
        f"seen it accept: {accepted.get('error')!r}")
    assert accepted.get("tls_version"), (
        f"the advertised endpoint did not complete a TLS handshake "
        f"(error {accepted.get('tls_error')!r})")
    probe = _invoke(ctx, {"op": "sasl_probe", "bootstrap": _routed(ctx, bootstrap),
                                   "mechanism": _RIGHT_MECHANISM, "timeout_s": 30,
                                   "sasl_handshake_api_key": _SASL_HANDSHAKE_API_KEY})
    if not probe.get("ok"):
        raise _dp_fail(
            f"the advertised endpoint {probe.get('target')!r} accepted TCP and TLS but could not "
            f"complete a pre-auth Kafka exchange (stage {probe.get('stage')!r}): "
            f"{probe.get('error')!r}. A socket that accepts and an MSK broker that answers are "
            f"different things and this is the second")
    assert probe.get("api_versions_error_code") == 0, (
        f"ApiVersions on the advertised endpoint {probe.get('target')!r} returned error_code "
        f"{probe.get('api_versions_error_code')!r}, expected 0")
    if probe.get("sasl_handshake_version_used", 0) >= 1:
        mechs = probe.get("enabled_mechanisms")
        assert isinstance(mechs, list) and _RIGHT_MECHANISM in mechs, (
            f"the advertised endpoint's SaslHandshake response listed enabled_mechanisms="
            f"{mechs!r}, which does not include {_RIGHT_MECHANISM!r} — the one mechanism this "
            f"cluster was created with")
    print(f"[check] advertised {accepted.get('target')!r} accepted in "
          f"{accepted.get('seconds')!r}s, tls={accepted.get('tls_version')!r}, "
          f"mechanisms={probe.get('enabled_mechanisms')!r}")

    # ---- every unadvertised listener refuses, twice -------------------------------------------
    # Two rounds, not one: a single connect is one sample, and this is the negative half of the
    # twin. Both rounds must fail for the same port; the failure text of each is reported.
    ports = _probe_ports(bootstrap)
    for key in absent:
        port = ports[key]
        results = []
        for attempt in (1, 2):
            r = _invoke(ctx, {"op": "tcp_ready", "bootstrap": _routed(ctx, bootstrap, port),
                                       "timeout_s": 10})
            results.append(r)
            assert not r.get("connected"), (
                f"port {port} — the listener for {key}, which GetBootstrapBrokers did NOT "
                f"advertise for this cluster — ACCEPTED a connection on attempt {attempt} at "
                f"{r.get('target')!r} (peer {r.get('peer')!r}, tls "
                f"{r.get('tls_version')!r}). The advertised endpoint accepted too, so this is "
                f"a target that accepts on every port rather than one that publishes what it serves")
        print(f"[check] unadvertised {key} port {port} refused twice: "
              f"{[str(r.get('error'))[:90] for r in results]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
