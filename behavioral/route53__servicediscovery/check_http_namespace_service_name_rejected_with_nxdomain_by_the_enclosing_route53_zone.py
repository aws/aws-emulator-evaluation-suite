"""http-namespace-service-name-rejected-with-nxdomain-by-the-enclosing-route53-zone."""
from __future__ import annotations

import base64
import io
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-namespace-service-name-rejected-with-nxdomain-by-the-enclosing-route53-zone"
GROUP = "namespace-types"
SERVICES = ["route53", "servicediscovery"]

_LABEL = "sim2real-xsvc-httpnx"
_DNS_ADDR = "198.51.100.61"
_HTTP_ADDR = "198.51.100.62"
_SERVICE = "web"
_RR_A = 1
_RCODE_NXDOMAIN = 3

# Sends one length-prefixed DNS message over TCP to the given server and hands the raw answer back.
_FORWARDER = '''
import base64
import socket


def _take(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("short read: %d of %d" % (len(buf), n))
        buf += chunk
    return buf


def handler(event, context):
    msg = base64.b64decode(event["message"])
    try:
        with socket.create_connection((event["host"], 53), timeout=6) as sock:
            sock.sendall(len(msg).to_bytes(2, "big") + msg)
            size = int.from_bytes(_take(sock, 2), "big")
            return {"answer": base64.b64encode(_take(sock, size)).decode()}
    except Exception as exc:
        return {"failure": repr(exc)}
'''


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s of deletes; {absent} clean reads")
            time.sleep(interval_s)


def _until(read, ok, *, what, budget_s=240.0):
    """Read until ``ok(value)`` holds; raise naming the last value once the budget is spent."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _finished(sd, op_id):
    """The Cloud Map operation once its status is SUCCESS or FAIL."""
    return _until(
        lambda: sd.get_operation(OperationId=op_id)["Operation"],
        lambda op: op["Status"] in ("SUCCESS", "FAIL"),
        what=f"operation {op_id} reaching a final status",
    )


def _remove_namespace(sd, create_op_id):
    """Delete the namespace the create operation produced, after that operation settles."""
    op = _finished(sd, create_op_id)
    if op["Status"] != "SUCCESS":
        return
    ns_id = op["Targets"]["NAMESPACE"]
    for attempt in range(8):
        try:
            del_op = sd.delete_namespace(Id=ns_id)["OperationId"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NamespaceNotFound":
                return
            if code != "ResourceInUse" or attempt == 7:
                raise
            time.sleep(2 * (attempt + 1))
            continue
        done = _finished(sd, del_op)
        if done["Status"] != "SUCCESS":
            raise AssertionError(f"namespace {ns_id} delete ended {done['Status']}: {done.get('ErrorMessage')!r}")
        return


def _remove_service(sd, service_id):
    """Deregister every instance and wait for each, then delete the now-empty service."""
    try:
        pages = list(sd.get_paginator("list_instances").paginate(ServiceId=service_id))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ServiceNotFound":
            return
        raise
    for page in pages:
        for inst in page["Instances"]:
            try:
                op_id = sd.deregister_instance(ServiceId=service_id, InstanceId=inst["Id"])["OperationId"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "InstanceNotFound":
                    continue
                raise
            _finished(sd, op_id)
    for attempt in range(8):
        try:
            sd.delete_service(Id=service_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ServiceNotFound":
                return
            if code != "ResourceInUse" or attempt == 7:
                raise
            time.sleep(2 * (attempt + 1))


def _namespace(ctx, sd, create, name):
    """Create one namespace, register its delete, and return its id once it exists."""
    op_id = create(
        Name=name,
        CreatorRequestId=ctx.unique_name("sim2real-req-"),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["OperationId"]
    ctx.on_cleanup(lambda o=op_id: _remove_namespace(sd, o))
    op = _finished(sd, op_id)
    assert op["Status"] == "SUCCESS", f"creating namespace {name!r} ended {op['Status']!r}: {op.get('ErrorMessage')!r}"
    return op["Targets"]["NAMESPACE"]


def _service_with_instance(ctx, sd, ns_id, address, **extra):
    """A service named web in the namespace holding one instance at ``address``."""
    service_id = sd.create_service(
        Name=_SERVICE, NamespaceId=ns_id, Tags=[{"Key": "sim2real", "Value": _LABEL}], **extra
    )["Service"]["Id"]
    ctx.on_cleanup(lambda s=service_id: _remove_service(sd, s))
    op = _finished(
        sd,
        sd.register_instance(
            ServiceId=service_id, InstanceId="node-1", Attributes={"AWS_INSTANCE_IPV4": address}
        )["OperationId"],
    )
    assert op["Status"] == "SUCCESS", f"registering node-1 at {address} ended {op['Status']!r}: {op.get('ErrorMessage')!r}"


def _question(name, txid):
    """A DNS query message for the A record of ``name``, recursion not requested."""
    labels = b"".join(len(p).to_bytes(1, "big") + p.encode() for p in name.strip(".").split("."))
    return struct.pack(">6H", txid, 0x0000, 1, 0, 0, 0) + labels + b"\x00" + struct.pack(">2H", _RR_A, 1)


def _skip_name(buf, at):
    """Offset just past the (possibly compressed) domain name starting at ``at``."""
    while True:
        length = buf[at]
        if length == 0:
            return at + 1
        if length >= 0xC0:
            return at + 2
        at += 1 + length


def _decode(buf):
    """The header bits the check grades and the A addresses in the answer section."""
    txid, flags, n_q, n_ans = struct.unpack(">4H", buf[:8])
    at = 12
    for _ in range(n_q):
        at = _skip_name(buf, at) + 4
    addresses = []
    for _ in range(n_ans):
        at = _skip_name(buf, at)
        rtype, _klass, _ttl, rdlen = struct.unpack(">HHIH", buf[at : at + 10])
        at += 10
        if rtype == _RR_A and rdlen == 4:
            addresses.append(".".join(str(octet) for octet in buf[at : at + 4]))
        at += rdlen
    return {
        "txid": txid,
        "qr": bool(flags >> 15 & 1),
        "aa": bool(flags >> 10 & 1),
        "rcode": flags & 0x000F,
        "answer_count": n_ans,
        "addresses": addresses,
    }


def _forwarder(ctx):
    """A function outside any VPC whose role only trusts Lambda; returns (lambda client, name)."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role_name = ctx.unique_name("sim2real-xsvc-httpnx-r-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": _LABEL}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-xsvc-httpnx-f-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    bundle = io.BytesIO()
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.writestr("relay.py", _FORWARDER)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn_name,
                Runtime="python3.13",
                Handler="relay.handler",
                Role=role_arn,
                Code={"ZipFile": bundle.getvalue()},
                Timeout=20,
                Tags={"sim2real": _LABEL},
            )
            break
        except ClientError as exc:
            # A just-created role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(1.5 * (attempt + 1))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return lam, fn_name


def _lookup(ctx, lam, fn_name, host, name, txid):
    """Ask ``host`` for the A record of ``name`` through the forwarder; every query is logged."""
    query = _question(name, txid)
    reply = None
    try:
        out = lam.invoke(
            FunctionName=fn_name,
            Payload=json.dumps({"host": host, "message": base64.b64encode(query).decode()}).encode(),
        )
        body = json.loads(out["Payload"].read())
        assert "FunctionError" not in out, f"the forwarder function raised: {body!r}"
        assert "answer" in body, f"no DNS reply from {host} for {name}: {body.get('failure')!r}"
        reply = base64.b64decode(body["answer"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="route53")
    return _decode(reply)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """The Route 53 zone of a DNS namespace answers its own service name, but a service of an HTTP
    namespace named under that zone gets an authoritative NXDOMAIN: HTTP namespaces publish no DNS.

    Reference: https://docs.aws.amazon.com/cloud-map/latest/dg/creating-namespaces.html
    """
    sd, r53 = ctx.client("servicediscovery"), ctx.client("route53")
    stem = ctx.unique_name(_LABEL).lower().replace("_", "-")
    dns_name = f"{stem}.example.test"
    http_name = f"api.{dns_name}"

    dns_ns = _namespace(ctx, sd, sd.create_public_dns_namespace, dns_name)
    http_ns = _namespace(ctx, sd, sd.create_http_namespace, http_name)
    _service_with_instance(ctx, sd, dns_ns, _DNS_ADDR, DnsConfig={"DnsRecords": [{"Type": "A", "TTL": 30}]})
    _service_with_instance(ctx, sd, http_ns, _HTTP_ADDR)

    # The HTTP namespace's instance exists and is served through the API.
    via_api = _until(
        lambda: sd.discover_instances(NamespaceName=http_name, ServiceName=_SERVICE)["Instances"],
        bool,
        what=f"DiscoverInstances returning the instance in {http_name}",
    )
    got = [i["Attributes"].get("AWS_INSTANCE_IPV4") for i in via_api]
    assert got == [_HTTP_ADDR], f"DiscoverInstances in {http_name} returned {got!r}, expected [{_HTTP_ADDR!r}]"
    assert sd.get_namespace(Id=http_ns)["Namespace"]["Type"] == "HTTP", "the second namespace is not of type HTTP"

    zone_id = sd.get_namespace(Id=dns_ns)["Namespace"]["Properties"]["DnsProperties"]["HostedZoneId"]
    name_servers = r53.get_hosted_zone(Id=zone_id)["DelegationSet"]["NameServers"]
    assert name_servers, "the DNS namespace's hosted zone lists no name servers"
    server = name_servers[0]

    record_name = f"{_SERVICE}.{dns_name}."
    _until(
        lambda: r53.list_resource_record_sets(
            HostedZoneId=zone_id, StartRecordName=record_name, StartRecordType="A", MaxItems="1"
        )["ResourceRecordSets"],
        lambda rrs: bool(rrs) and rrs[0]["Name"] == record_name,
        what=f"Route 53 holding the A record {record_name}",
    )

    lam, fn_name = _forwarder(ctx)

    # Positive control on the same zone and server: the DNS namespace's service resolves.
    served = _until(
        lambda: _lookup(ctx, lam, fn_name, server, f"{_SERVICE}.{dns_name}", 0x3E01),
        lambda r: r["rcode"] == 0 and r["answer_count"] > 0,
        what=f"{server} answering {_SERVICE}.{dns_name}",
        budget_s=60.0,
    )
    assert served["addresses"] == [_DNS_ADDR], (
        f"{_SERVICE}.{dns_name} resolved to {served['addresses']!r}, expected [{_DNS_ADDR!r}]"
    )

    refused = _lookup(ctx, lam, fn_name, server, f"{_SERVICE}.{http_name}", 0x3E02)
    assert refused["txid"] == 0x3E02 and refused["qr"], f"the reply does not answer the query sent: {refused!r}"
    assert (refused["rcode"], refused["aa"]) == (_RCODE_NXDOMAIN, True), (
        f"{_SERVICE}.{http_name} got rcode={refused['rcode']} aa={refused['aa']}, expected an authoritative NXDOMAIN"
    )
    assert refused["answer_count"] == 0, f"{_SERVICE}.{http_name} carried {refused['answer_count']} answer(s)"

    # The zone itself holds no record under the HTTP namespace's name.
    under_http = [
        rr["Name"]
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rr in page["ResourceRecordSets"]
        if rr["Name"].endswith(f"{http_name}.")
    ]
    assert under_http == [], f"the zone holds records under the HTTP namespace's name: {under_http!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
