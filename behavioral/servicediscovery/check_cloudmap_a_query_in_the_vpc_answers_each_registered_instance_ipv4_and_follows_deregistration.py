"""cloudmap-a-query-in-the-vpc-answers-each-registered-instance-ipv4-and-follows-deregistration."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import secrets
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudmap-a-query-in-the-vpc-answers-each-registered-instance-ipv4-and-follows-deregistration"
GROUP = "dns-resolution"
SERVICES = ["servicediscovery"]


_TAGS = [{"Key": "sim2real", "Value": CHECK}]

_RELAY_SRC = '''
import base64
import socket


def _read(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed early")
        buf += chunk
    return buf


def handler(event, context):
    results = []
    for item in event["queries"]:
        msg = base64.b64decode(item)
        try:
            with socket.create_connection((event["server"], 53), timeout=5) as sock:
                sock.settimeout(5)
                sock.sendall(len(msg).to_bytes(2, "big") + msg)
                size = int.from_bytes(_read(sock, 2), "big")
                results.append({"reply": base64.b64encode(_read(sock, size)).decode()})
        except OSError as exc:
            results.append({"error": type(exc).__name__ + ": " + str(exc)})
    return {"results": results}
'''

_TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
    "Action": "sts:AssumeRole"}]}
_ENI_ONLY = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow",
    "Action": ["ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces",
               "ec2:DeleteNetworkInterface"],
    "Resource": "*"}]}


def _code(exc):
    return exc.response.get("Error", {}).get("Code", "")


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(probe, done, *, timeout_s, what, interval_s=1.0):
    """Poll an observable condition to a deadline, backing off from interval_s; last quoted."""
    deadline = time.monotonic() + timeout_s
    delay = interval_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out after {timeout_s}s waiting for {what}; last={last!r}")
        time.sleep(delay)
        delay = min(delay * 1.6, 8.0)


def _retry_in_use(call):
    """Run call(), retrying ResourceInUse while an earlier asynchronous operation finishes."""
    delay = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if _code(exc) != "ResourceInUse" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)


def _namespace(ctx):
    """A private DNS namespace in the shared VPC, waited to SUCCESS. Returns (id, name)."""
    sd = ctx.client("servicediscovery")
    name = ctx.unique_name("sim2real-behav-cm-").lower().replace("_", "-") + ".local"
    op = sd.create_private_dns_namespace(
        Name=name, Vpc=ctx.network().vpc_id, Tags=_TAGS)["OperationId"]
    done = _poll(lambda: sd.get_operation(OperationId=op)["Operation"],
                 lambda o: o["Status"] in ("SUCCESS", "FAIL"),
                 timeout_s=_budget_s(ctx, 300), what=f"namespace operation {op} to finish")
    assert done["Status"] == "SUCCESS", f"the namespace operation ended {done!r}"
    ns_id = done["Targets"]["NAMESPACE"]
    ctx.on_cleanup(lambda: _delete_namespace(sd, ns_id))
    return ns_id, name


def _delete_namespace(sd, ns_id):
    """Delete the namespace and give the asynchronous delete a short bounded look."""
    try:
        op = _retry_in_use(lambda: sd.delete_namespace(Id=ns_id))["OperationId"]
    except ClientError as exc:
        if _code(exc) == "NamespaceNotFound":
            return
        raise
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        status = sd.get_operation(OperationId=op)["Operation"]
        if status["Status"] == "SUCCESS":
            return
        if status["Status"] == "FAIL":
            raise AssertionError(f"namespace delete {op} failed: {status!r}")
        time.sleep(2)


def _service(ctx, ns_id, record_type, ttl, *, custom_health=False):
    """A MULTIVALUE service with one record type; its teardown empties then deletes it."""
    sd = ctx.client("servicediscovery")
    name = ctx.unique_name("sim2real-behav-sv-").lower().replace("_", "-")
    kwargs = dict(Name=name, NamespaceId=ns_id, Tags=_TAGS,
                  DnsConfig={"RoutingPolicy": "MULTIVALUE",
                             "DnsRecords": [{"Type": record_type, "TTL": ttl}]})
    if custom_health:
        kwargs["HealthCheckCustomConfig"] = {"FailureThreshold": 1}
    sid = sd.create_service(**kwargs)["Service"]["Id"]
    ctx.on_cleanup(lambda: _delete_service(sd, sid))
    return sid, name


def _delete_service(sd, sid):
    """Deregister what is left, wait for the list to empty, then delete the service."""
    try:
        for inst in _list_instances(sd, sid):
            try:
                sd.deregister_instance(ServiceId=sid, InstanceId=inst)
            except ClientError as exc:
                if _code(exc) not in ("InstanceNotFound", "ServiceNotFound"):
                    raise
        _poll(lambda: _list_instances(sd, sid), lambda left: not left,
              timeout_s=45, what=f"service {sid} to hold no instance")
        _retry_in_use(lambda: sd.delete_service(Id=sid))
    except ClientError as exc:
        if _code(exc) != "ServiceNotFound":
            raise


def _list_instances(sd, sid):
    out = []
    for page in sd.get_paginator("list_instances").paginate(ServiceId=sid):
        out.extend(i["Id"] for i in page.get("Instances", []))
    return out


def _exec_role(ctx):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-cm-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    iam.put_role_policy(RoleName=name, PolicyName="eni-only",
                        PolicyDocument=json.dumps(_ENI_ONLY))
    return arn


def _delete_role(iam, name):
    try:
        for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if _code(exc) != "NoSuchEntity":
            raise


def _relay(ctx):
    """A Lambda in the shared VPC that forwards raw DNS messages over TCP; returns its name."""
    lam = ctx.client("lambda")
    net = ctx.network()
    role_arn = _exec_role(ctx)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _RELAY_SRC)
    fn = ctx.unique_name("sim2real-behav-cm-fn-")
    deadline = time.monotonic() + 180
    while True:
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, Timeout=60, MemorySize=128, Tags={"sim2real": CHECK},
                VpcConfig={"SubnetIds": net.subnet_ids[:2],
                           "SecurityGroupIds": [net.security_group_id]})
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            retry = _code(exc) == "InvalidParameterValueException" and any(
                s in msg for s in ("cannot be assumed", "does not have permissions",
                                   "CreateNetworkInterface"))
            if not retry or time.monotonic() >= deadline:
                raise
            time.sleep(2)
    ctx.on_cleanup(lambda: _delete_function(lam, fn))
    cfg = _poll(lambda: lam.get_function_configuration(FunctionName=fn),
                lambda c: c.get("State") in ("Active", "Failed"),
                timeout_s=_budget_s(ctx, 300), what=f"function {fn} to leave Pending")
    assert cfg["State"] == "Active", f"the relay function is {cfg['State']!r}: {cfg.get('StateReason')!r}"
    return fn


def _delete_function(lam, fn):
    try:
        lam.delete_function(FunctionName=fn)
    except ClientError as exc:
        if _code(exc) != "ResourceNotFoundException":
            raise


_QTYPE = {"A": 1, "SRV": 33, "AAAA": 28}


def _query(name, rtype):
    """(transaction id, wire message) for one recursive question."""
    qid = secrets.randbits(15) + 1
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split(".")) + b"\x00"
    return qid, struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", _QTYPE[rtype], 1)


def _name_at(buf, off):
    labels, end, hops = [], None, 0
    while True:
        n = buf[off]
        if n & 0xC0 == 0xC0:
            end = off + 2 if end is None else end
            off = ((n & 0x3F) << 8) | buf[off + 1]
            hops += 1
            assert hops < 32, "DNS compression loop"
        elif n == 0:
            return ".".join(labels) + ".", (off + 1 if end is None else end)
        else:
            labels.append(buf[off + 1:off + 1 + n].decode("ascii"))
            off += 1 + n


def _parse(raw, qid):
    """{"rcode", "answers": [{name, type, ttl, data}], "authority_types"} of a reply."""
    rid, flags, qd, an, ns, _ar = struct.unpack(">HHHHHH", raw[:12])
    assert rid == qid and flags & 0x8000, f"reply id {rid} flags {flags:#06x} for query {qid}"
    off = 12
    for _ in range(qd):
        _n, off = _name_at(raw, off)
        off += 4

    def records(count, off):
        out = []
        for _ in range(count):
            name, off = _name_at(raw, off)
            rtype, _cls, ttl, size = struct.unpack(">HHIH", raw[off:off + 10])
            off += 10
            if rtype == 1:
                data = ".".join(str(b) for b in raw[off:off + size])
            elif rtype == 33:
                prio, weight, port = struct.unpack(">HHH", raw[off:off + 6])
                data = (prio, weight, port, _name_at(raw, off + 6)[0])
            else:
                data = raw[off:off + size].hex()
            out.append({"name": name, "type": rtype, "ttl": ttl, "data": data})
            off += size
        return out, off

    answers, off = records(an, off)
    authority, _off = records(ns, off)
    return {"rcode": flags & 0xF, "answers": answers,
            "authority_types": sorted({r["type"] for r in authority})}


def _ask(ctx, fn, resolver, name, rtype):
    """One recursive query sent from inside the VPC; the exchange is logged either way."""
    qid, msg = _query(name, rtype)
    reply = None
    try:
        resp = ctx.client("lambda").invoke(
            FunctionName=fn, Payload=json.dumps(
                {"server": resolver, "queries": [base64.b64encode(msg).decode()]}).encode())
        body = json.loads(resp["Payload"].read())
        assert not resp.get("FunctionError"), f"the relay failed to run: {body!r}"
        item = body["results"][0]
        assert "reply" in item, f"the query for {name} {rtype} to {resolver} failed: {item!r}"
        reply = base64.b64decode(item["reply"])
    finally:
        ctx.dns_exchange(msg, reply, vantage="vpc", service="servicediscovery")
    return _parse(reply, qid)


_TTL = 10
_ADDRESSES = ["10.77.0.11", "10.77.0.12"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """An A query for service.namespace, asked of the VPC's Resolver from inside the namespace's
    VPC, is answered with exactly the registered instances' IPv4 addresses and follows a
    deregistration.

    Reference: https://docs.aws.amazon.com/cloud-map/latest/dg/creating-namespaces.html
    """
    sd = ctx.client("servicediscovery")
    ns_id, ns_name = _namespace(ctx)
    sid, svc_name = _service(ctx, ns_id, "A", _TTL)
    fn = _relay(ctx)
    resolver = str(ipaddress.ip_network(ctx.network().cidr).network_address + 2)
    fqdn = f"{svc_name}.{ns_name}"

    ids = []
    for i, address in enumerate(_ADDRESSES):
        iid = ctx.unique_name(f"sim2real-behav-i{i}-").lower().replace("_", "-")
        sd.register_instance(ServiceId=sid, InstanceId=iid,
                             Attributes={"AWS_INSTANCE_IPV4": address})
        ids.append(iid)

    def answer():
        return _ask(ctx, fn, resolver, fqdn, "A")

    def addresses(reply):
        return sorted(r["data"] for r in reply["answers"] if r["type"] == 1)

    both = _poll(answer, lambda r: addresses(r) == _ADDRESSES,
                 timeout_s=_budget_s(ctx, 240),
                 what=f"{fqdn} to answer with {_ADDRESSES!r} from inside the VPC")
    assert both["rcode"] == 0, f"the answer for {fqdn} has rcode {both['rcode']!r}: {both!r}"
    for rec in both["answers"]:
        assert rec["name"].rstrip(".") == fqdn and rec["type"] == 1, (
            f"every answer record is an A record owned by {fqdn}: {rec!r}")
        assert 0 <= rec["ttl"] <= _TTL, (
            f"the record TTL is at most the service's configured {_TTL}, got {rec['ttl']!r}")

    sd.deregister_instance(ServiceId=sid, InstanceId=ids[0])
    left = _poll(answer, lambda r: addresses(r) == _ADDRESSES[1:],
                 timeout_s=_budget_s(ctx, 240),
                 what=f"{fqdn} to answer only with {_ADDRESSES[1:]!r} after one deregistration")
    assert left["rcode"] == 0, f"the answer after deregistration has rcode {left['rcode']!r}"
    assert addresses(left) == _ADDRESSES[1:], (
        f"after deregistering the instance holding {_ADDRESSES[0]}, the name answers with "
        f"{addresses(left)!r}, expected {_ADDRESSES[1:]!r}")
    registered = _list_instances(sd, sid)
    assert registered == ids[1:], (
        f"ListInstances reports {registered!r}, expected only {ids[1:]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
