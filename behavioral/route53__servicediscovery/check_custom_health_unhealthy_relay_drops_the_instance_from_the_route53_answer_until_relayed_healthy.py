"""custom-health-unhealthy-relay-drops-the-instance-from-the-route53-answer-until-relayed-healthy."""
from __future__ import annotations

import base64
import io
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-health-unhealthy-relay-drops-the-instance-from-the-route53-answer-until-relayed-healthy"
GROUP = "custom-health"
SERVICES = ["route53", "servicediscovery"]

_LABEL = "sim2real-xsvc-chealth"
_ADDR = {"node-a": "192.0.2.31", "node-b": "192.0.2.32"}
_TTL = 15
_QTYPE_A = 1

# One TCP DNS exchange per invocation; the function returns raw bytes or the failure text.
_FORWARDER = '''
import base64
import socket


def _recv_n(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("peer closed with %d of %d bytes read" % (len(buf), n))
        buf += chunk
    return buf


def handler(event, context):
    try:
        msg = base64.b64decode(event["msg"])
        with socket.create_connection((event["ns"], 53), timeout=5) as sock:
            sock.sendall(len(msg).to_bytes(2, "big") + msg)
            n = int.from_bytes(_recv_n(sock, 2), "big")
            return {"answer": base64.b64encode(_recv_n(sock, n)).decode()}
    except Exception as exc:
        return {"failure": "%s: %s" % (type(exc).__name__, exc)}
'''


def _teardown(undo, *not_found):
    """A cleanup that returns only on the resource's own not-found codes and raises the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, ok, *, within_s, waiting_for, pause_s=2.0):
    """Read until ``ok`` holds; raise with the last value once ``within_s`` has passed."""
    stop = time.monotonic() + within_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"no {waiting_for} within {within_s}s; last read {seen!r}")
        time.sleep(pause_s)


def _finished(sd, op_id):
    return _until(
        lambda: sd.get_operation(OperationId=op_id)["Operation"],
        lambda op: op["Status"] in ("SUCCESS", "FAIL"),
        within_s=300,
        waiting_for=f"terminal status of operation {op_id}",
    )


def _remove_namespace(sd, op_id):
    """Delete the namespace the create operation produced, retrying while services still hold it."""
    op = _finished(sd, op_id)
    if op["Status"] != "SUCCESS":
        return
    ns_id = op["Targets"]["NAMESPACE"]
    for attempt in range(10):
        try:
            del_op = sd.delete_namespace(Id=ns_id)["OperationId"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NamespaceNotFound":
                return
            if code != "ResourceInUse" or attempt == 9:
                raise
            time.sleep(min(2**attempt, 20))
            continue
        status = _finished(sd, del_op)["Status"]
        assert status == "SUCCESS", f"namespace delete ended {status!r}"
        return


def _remove_service(sd, svc_id):
    """Deregister every instance left in the service, then delete it once it is free."""
    for attempt in range(10):
        try:
            for page in sd.get_paginator("list_instances").paginate(ServiceId=svc_id):
                for item in page["Instances"]:
                    try:
                        op_id = sd.deregister_instance(ServiceId=svc_id, InstanceId=item["Id"])["OperationId"]
                        _finished(sd, op_id)
                    except ClientError as exc:
                        if exc.response["Error"]["Code"] != "InstanceNotFound":
                            raise
            sd.delete_service(Id=svc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ServiceNotFound":
                return
            if code != "ResourceInUse" or attempt == 9:
                raise
            time.sleep(min(2**attempt, 20))


def _query(name):
    head = struct.pack(">HHHHHH", 0x2C4D, 0, 1, 0, 0, 0)  # RD clear: ask the authority itself
    body = b"".join(bytes([len(lbl)]) + lbl.encode("ascii") for lbl in name.rstrip(".").split("."))
    return head + body + b"\x00" + struct.pack(">HH", _QTYPE_A, 1)


def _name_at(buf, at):
    parts, resume, jumps = [], None, 0
    while True:
        n = buf[at]
        if n >= 0xC0:
            if resume is None:
                resume = at + 2
            at = ((n & 0x3F) << 8) | buf[at + 1]
            jumps += 1
            assert jumps < 32, "DNS name compression loops"
            continue
        if n == 0:
            return ".".join(parts).lower(), (at + 1 if resume is None else resume)
        parts.append(buf[at + 1 : at + 1 + n].decode("ascii"))
        at += 1 + n


def _decode(buf):
    """RCODE, the AA flag and the A answers as (name, ttl, address) tuples."""
    _qid, flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", buf[:12])
    at = 12
    for _ in range(qdcount):
        _, at = _name_at(buf, at)
        at += 4
    answers = []
    for _ in range(ancount):
        name, at = _name_at(buf, at)
        rtype, _cls, ttl, size = struct.unpack(">HHIH", buf[at : at + 10])
        at += 10
        if rtype == _QTYPE_A:
            answers.append((name, ttl, ".".join(str(b) for b in buf[at : at + 4])))
        at += size
    return {"rcode": flags & 0xF, "aa": bool(flags & 0x0400), "answers": sorted(answers)}


def _forwarder(ctx):
    """A function outside any VPC whose role carries only its trust policy."""
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    role = ctx.unique_name("sim2real-xsvc-chealth-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-chealth-fn-")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("relay.py", _FORWARDER)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="relay.handler", Role=role_arn,
                Code={"ZipFile": archive.getvalue()}, Timeout=20, Tags={"sim2real": _LABEL},
            )
            break
        except ClientError as exc:
            # A just-created role can be refused as not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    def ask(ns, name):
        msg, raw = _query(name), None
        try:
            out = lam.invoke(FunctionName=fn, Payload=json.dumps(
                {"ns": ns, "msg": base64.b64encode(msg).decode()}).encode())
            got = json.loads(out["Payload"].read())
            assert not out.get("FunctionError"), f"the forwarding function raised: {got!r}"
            assert "answer" in got, f"no DNS reply from {ns}: {got.get('failure')!r}"
            raw = base64.b64decode(got["answer"])
        finally:
            ctx.dns_exchange(msg, raw, vantage="function", service="route53")
        return _decode(raw)

    return ask


def _health(sd, svc_id):
    return sd.get_instances_health_status(ServiceId=svc_id)["Status"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """A relayed UNHEALTHY custom status takes the instance's address out of the Route 53 answer for
    the service name while its sibling stays answered, and a relayed HEALTHY status brings it back.

    Reference: https://docs.aws.amazon.com/cloud-map/latest/dg/services-health-checks.html
    """
    sd, r53 = ctx.client("servicediscovery"), ctx.client("route53")
    zone = ctx.unique_name("sim2real-xsvc-ch-").lower().replace("_", "-") + ".example.test"
    ns_op = sd.create_public_dns_namespace(
        Name=zone, CreatorRequestId=ctx.unique_name("ch-ns-"), Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["OperationId"]
    ctx.on_cleanup(lambda: _remove_namespace(sd, ns_op))
    done = _finished(sd, ns_op)
    assert done["Status"] == "SUCCESS", f"public namespace create ended {done['Status']!r}"
    ns_id = done["Targets"]["NAMESPACE"]
    zone_id = sd.get_namespace(Id=ns_id)["Namespace"]["Properties"]["DnsProperties"]["HostedZoneId"]
    authority = r53.get_hosted_zone(Id=zone_id)["DelegationSet"]["NameServers"][0]

    svc = sd.create_service(
        Name="api", NamespaceId=ns_id, HealthCheckCustomConfig={},
        DnsConfig={"RoutingPolicy": "MULTIVALUE", "DnsRecords": [{"Type": "A", "TTL": _TTL}]},
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Service"]
    ctx.on_cleanup(lambda sid=svc["Id"]: _remove_service(sd, sid))
    for inst, addr in _ADDR.items():
        reg = sd.register_instance(ServiceId=svc["Id"], InstanceId=inst, Attributes={"AWS_INSTANCE_IPV4": addr})
        status = _finished(sd, reg["OperationId"])["Status"]
        assert status == "SUCCESS", f"registering {inst} ended {status!r}"

    ask = _forwarder(ctx)
    fqdn = f"api.{zone}"
    both = sorted((fqdn, _TTL, a) for a in _ADDR.values())
    _until(lambda: ask(authority, fqdn), lambda r: r["answers"] == both, within_s=180,
           waiting_for="an answer naming both registered addresses")
    before = _service_records(r53, zone_id, fqdn)
    assert sorted(before) == sorted(_ADDR), f"the zone holds A record sets for {sorted(before)!r}, expected one per instance"
    checks = {inst: rr.get("HealthCheckId") for inst, rr in before.items()}
    assert all(checks.values()) and len(set(checks.values())) == len(checks), (
        f"each instance's record set should carry its own health check id, got {checks!r}"
    )
    for inst, hc in checks.items():
        linked = r53.get_health_check(HealthCheckId=hc)["HealthCheck"].get("LinkedService", {})
        assert linked.get("ServicePrincipal") == "servicediscovery.amazonaws.com", (
            f"{inst}'s health check should be linked to the Cloud Map service principal, got {linked!r}"
        )

    sd.update_instance_custom_health_status(ServiceId=svc["Id"], InstanceId="node-a", Status="UNHEALTHY")
    _until(lambda: _health(sd, svc["Id"]), lambda h: h.get("node-a") == "UNHEALTHY", within_s=150,
           waiting_for="node-a to read UNHEALTHY")
    only_b = [(fqdn, _TTL, _ADDR["node-b"])]
    dropped = _until(lambda: ask(authority, fqdn), lambda r: r["answers"] == only_b, within_s=180,
                     waiting_for="an answer naming node-b alone")
    assert dropped["rcode"] == 0 and dropped["aa"], f"expected an authoritative NOERROR answer, got {dropped!r}"
    kept = _service_records(r53, zone_id, fqdn)
    assert {i: rr.get("HealthCheckId") for i, rr in kept.items()} == checks, (
        f"the unhealthy instance keeps its record set and health check; the zone now holds {kept!r}"
    )

    sd.update_instance_custom_health_status(ServiceId=svc["Id"], InstanceId="node-a", Status="HEALTHY")
    _until(lambda: ask(authority, fqdn), lambda r: r["answers"] == both, within_s=180,
           waiting_for="node-a's address to return to the answer")
    _until(lambda: _health(sd, svc["Id"]), lambda h: h == {"node-a": "HEALTHY", "node-b": "HEALTHY"},
           within_s=120, waiting_for="both instances to read HEALTHY")

    dereg = sd.deregister_instance(ServiceId=svc["Id"], InstanceId="node-a")["OperationId"]
    status = _finished(sd, dereg)["Status"]
    assert status == "SUCCESS", f"deregistering node-a ended {status!r}"
    left = _until(lambda: _service_records(r53, zone_id, fqdn), lambda recs: "node-a" not in recs,
                  within_s=120, waiting_for="node-a's record set to leave the zone")
    assert sorted(left) == ["node-b"], f"only node-b's record set should remain, got {sorted(left)!r}"

def _service_records(r53, zone_id, fqdn):
    """The service name's A record sets in the zone, keyed by SetIdentifier."""
    out = {}
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rr in page["ResourceRecordSets"]:
            if rr["Name"].rstrip(".").lower() == fqdn and rr["Type"] == "A":
                out[rr["SetIdentifier"]] = rr
    return out

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
