"""msk-serverless-refuses-a-scram-client-and-serves-the-iam-client-on-the-same-socket."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "msk-serverless-refuses-a-scram-client-and-serves-the-iam-client-on-the-same-socket"
GROUP = 'native-dataplane'
SERVICES = ['kafka']

# MSK Serverless speaks SASL/IAM over TLS on 9098 and offers no other listener at all.
_IAM_PORT = 9098

# The mechanism the cluster does NOT support. SASL/SCRAM is a real MSK mechanism — it is what a
# PROVISIONED cluster with Sasl.Scram enabled advertises — so this is not a nonsense string: it is
# a valid mechanism asked of a cluster that does not offer it, which is exactly the case an
# emulator that treats ClientAuthentication as a stored field cannot distinguish.
_WRONG_MECHANISM = "SCRAM-SHA-512"
_RIGHT_MECHANISM = "AWS_MSK_IAM"

# Kafka protocol constant, not an account-varying limit: UNSUPPORTED_SASL_MECHANISM.
_UNSUPPORTED_SASL_MECHANISM = 33
_SASL_HANDSHAKE_API_KEY = 17
_API_VERSIONS_API_KEY = 18

_FN_TIMEOUT_S = 300

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real", "Value": "kafka-dataplane"},
]


# A native data-plane FAIL marker, checked before any connection-error or not-implemented pattern.
# Load-bearing because the failure messages below interpolate errno text, and `Connection refused` /
# `timed out` would otherwise be read as an unrelated environment error.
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
        # SaslHandshake version below comes out of THIS answer rather than being pinned.
        out["stage"] = "api_versions"
        sock.sendall(_frame(18, 0, 1, b""))  # ApiVersions api key; _HANDLER_SRC has no access to
        # the outer module's _API_VERSIONS_API_KEY constant, unlike sasl_handshake_api_key below,
        # which arrives through `event` because THIS string is compiled as a module of its own.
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


# ===== plumbing ================================================================================


def _dp_fail(msg: str) -> AssertionError:
    """The native data-plane fidelity failure. Returned rather than raised so a call site keeps its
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
    and consumes the whole budget, while Serverless reaches ACTIVE in about 150 s. Serverless is also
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
    """DeleteCluster, then wait until the cluster is gone. A refused delete,
    an unexpected DescribeClusterV2 error or a delete that never progresses raises."""
    try:
        msk.delete_cluster(ClusterArn=arn)
    except ClientError as exc:
        if _code_of(exc) in ("NotFound", "ResourceNotFound"):
            return
        raise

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
    """Create the cluster in the run's private network and wait until its endpoint serves Kafka.

    Returns (msk, cluster_arn, bootstrap).
    """
    ec2, msk = ctx.client("ec2"), ctx.client("kafka")
    net = _network(ctx, ec2)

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
    bootstrap = _routed(ctx, bootstrap)
    ready = _await_data_plane(ctx, bootstrap)
    # The listener speaks TLS; the broker's identity is not verified (SimParity CONTRACT.md,
    # Artifact TLS). The barrier's Kafka metadata fetch is what proves a broker answers.
    assert ready.get("tls_version"), (
        f"the endpoint that accepted the connection did not complete a TLS handshake "
        f"(error {ready.get('tls_error')!r})")
    return msk, cluster_arn, bootstrap


# cap:c1 and NOT cap:c7. An earlier draft carried c7; that was wrong. SASL mechanism negotiation is
# AUTHENTICATION-mechanism selection validated against the cluster's declared ClientAuthentication —
# no policy or condition document is evaluated and no authorization decision is computed. c7 is
# reserved for the latter (see docs/TAXONOMY.md and the behavioral bar's note about a scaling policy
# that earned a spurious c7).
@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private",
      "plane:data")
def run(ctx) -> None:
    """An IAM-only MSK Serverless cluster refuses a SASL/SCRAM client at the Kafka SASL handshake
    with the broker's own error code and mechanism list, then serves the identical request once
    corrected to AWS_MSK_IAM — proving the refusal is the broker's, not an echoed config field."""
    _msk, _arn, bootstrap = _bring_up(ctx)
    base = {"bootstrap": bootstrap, "security_protocol": "SASL_SSL",
            "sasl_handshake_api_key": _SASL_HANDSHAKE_API_KEY}
    topic_a = ctx.unique_name("sim2real-behav-kdp-ok-")
    topic_b = ctx.unique_name("sim2real-behav-kdp-scram-")

    # ---- 1. positive control: the RIGHT mechanism works on this wiring -----------------------
    ok = _invoke(ctx, dict(base, op="admin", topic=topic_a, partitions=1,
                                    sasl_mechanism=_RIGHT_MECHANISM))
    if not ok.get("ok"):
        raise _dp_fail(
            f"the positive control failed: an AdminClient using SASL/{_RIGHT_MECHANISM} could not "
            f"create {topic_a!r} on {bootstrap!r} (stage {ok.get('stage')!r}): "
            f"{ok.get('error')!r}; connect attempts {ok.get('connect_attempts')!r}. Without this "
            f"leg the refusal below cannot be told from a broker that refuses everything")
    described_a = ok.get("described") or []
    assert len(described_a) == 1 and described_a[0].get("error_code") == 0, (
        f"the broker's own describe_topics for {topic_a!r} returned {described_a!r}; expected "
        f"exactly one entry with error_code 0 after a successful CreateTopics")

    # ---- 2+3. break exactly one thing, and read the broker's own mechanism list --------------
    probe = _invoke(ctx, dict(base, op="sasl_probe", mechanism=_WRONG_MECHANISM,
                                       timeout_s=30))
    if not probe.get("ok"):
        raise _dp_fail(
            f"the SASL handshake probe could not complete against {probe.get('target')!r} "
            f"(stage {probe.get('stage')!r}): {probe.get('error')!r}. The endpoint had already "
            f"accepted TCP and served a metadata request, so a failure here is the broker's SASL "
            f"front end, not reachability")
    assert probe.get("api_versions_error_code") == 0, (
        f"ApiVersions on {probe.get('target')!r} returned error_code "
        f"{probe.get('api_versions_error_code')!r}, expected 0; the mechanism list read below "
        f"comes from this exchange and cannot be trusted otherwise")
    assert probe.get("error_code") == _UNSUPPORTED_SASL_MECHANISM, (
        f"SaslHandshake(v{probe.get('sasl_handshake_version_used')!r}) offering "
        f"{_WRONG_MECHANISM!r} to an IAM-only MSK cluster returned error_code "
        f"{probe.get('error_code')!r}, expected {_UNSUPPORTED_SASL_MECHANISM} "
        f"(UNSUPPORTED_SASL_MECHANISM). The broker advertised "
        f"{probe.get('enabled_mechanisms')!r}")
    mechs = probe.get("enabled_mechanisms")
    if probe.get("sasl_handshake_version_used", 0) >= 1:
        # An independent read AT THE DESTINATION: the broker itself listing what it enables. The
        # accept set is deliberately not the full modelled enum — the discriminating pair is that
        # the right mechanism is present and the wrong one is not.
        assert isinstance(mechs, list) and _RIGHT_MECHANISM in mechs, (
            f"the broker's SaslHandshake response advertised enabled_mechanisms={mechs!r}, which "
            f"does not include {_RIGHT_MECHANISM!r} — yet the positive control authenticated with "
            f"it, so the list and the behaviour disagree")
        assert _WRONG_MECHANISM not in mechs, (
            f"the broker advertised enabled_mechanisms={mechs!r}, which includes "
            f"{_WRONG_MECHANISM!r} on a cluster created with ClientAuthentication "
            f"Sasl.Iam only and no Sasl.Scram")
    print(f"[check] broker advertised enabled_mechanisms={mechs!r} and answered "
          f"{probe['error_code']!r} for {_WRONG_MECHANISM!r}")

    # A real client configured for the wrong mechanism must also be refused, not merely told so.
    refused = _invoke(ctx, dict(base, op="admin", topic=topic_b, partitions=1,
                                         sasl_mechanism=_WRONG_MECHANISM, refusal_expected=True))
    assert not refused.get("ok"), (
        f"an AdminClient configured for SASL/{_WRONG_MECHANISM} SUCCEEDED against an IAM-only "
        f"cluster and created {topic_b!r}: {refused!r}")
    print(f"[check] kafka-python client using {_WRONG_MECHANISM!r} was refused: "
          f"{refused.get('error_class')!r} {str(refused.get('error'))[:200]!r}")

    # ---- 4. effect absent, read through the mechanism that DOES work -------------------------
    after = _invoke(ctx, dict(base, op="admin", topic=topic_a, partitions=1,
                                       sasl_mechanism=_RIGHT_MECHANISM))
    if not after.get("ok"):
        raise _dp_fail(
            f"the effect-absent read failed (stage {after.get('stage')!r}): {after.get('error')!r}")
    assert topic_b not in (after.get("topics") or []), (
        f"the refused SASL/{_WRONG_MECHANISM} client still created {topic_b!r}: the broker lists "
        f"{sorted(after.get('topics') or [])[:10]!r}")

    # ---- 5+6. restore the mechanism and demand the IDENTICAL call succeed --------------------
    restored = _invoke(ctx, dict(base, op="admin", topic=topic_b, partitions=1,
                                          sasl_mechanism=_RIGHT_MECHANISM))
    if not restored.get("ok"):
        raise _dp_fail(
            f"after restoring the mechanism to {_RIGHT_MECHANISM!r}, the IDENTICAL CreateTopics "
            f"for {topic_b!r} still failed (stage {restored.get('stage')!r}): "
            f"{restored.get('error')!r}. Without this leg the refusal above is indistinguishable "
            f"from a broker that refuses every CreateTopics")
    described_b = restored.get("described") or []
    assert len(described_b) == 1 and described_b[0].get("error_code") == 0, (
        f"after restoring the mechanism the broker's describe_topics for {topic_b!r} returned "
        f"{described_b!r}; expected exactly one entry with error_code 0")
    assert described_b[0].get("name") == topic_b, (
        f"describe_topics answered for {described_b[0].get('name')!r}, not the {topic_b!r} that "
        f"was asked for")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
