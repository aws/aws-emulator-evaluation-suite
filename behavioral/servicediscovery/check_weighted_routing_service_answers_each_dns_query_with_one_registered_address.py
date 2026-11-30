"""weighted-routing-service-answers-each-dns-query-with-one-registered-address."""
from __future__ import annotations

import base64
import io
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "weighted-routing-service-answers-each-dns-query-with-one-registered-address"
GROUP = "dns-data-plane"
SERVICES = ["servicediscovery"]

_SCENARIO = "cloudmap-weighted-answer"
_ADDRESSES = ["192.0.2.21", "192.0.2.22"]
_MAX_QUERIES = 30
_TTL = 60
_QUERY_ID = 0x5A17
_TYPE_A = 1

# The relay is a function outside any VPC: it forwards one TCP query and returns the raw reply or
# the error, and decides nothing itself.
_RELAY_SRC = '''
import base64
import socket


def _read_exact(conn, count):
    data = b""
    while len(data) < count:
        part = conn.recv(count - len(data))
        if not part:
            raise EOFError("connection closed after %d of %d bytes" % (len(data), count))
        data += part
    return data


def handler(event, context):
    try:
        query = base64.b64decode(event["query"])
        with socket.create_connection((event["server"], 53), timeout=5) as conn:
            conn.sendall(len(query).to_bytes(2, "big") + query)
            size = int.from_bytes(_read_exact(conn, 2), "big")
            return {"reply": base64.b64encode(_read_exact(conn, size)).decode()}
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc)}
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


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


def _poll(read, done, *, budget_s, what, interval_s=3.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up after {budget_s}s waiting for {what}; last={value!r}")
        time.sleep(interval_s)


def _operation(sd, operation_id, *, budget_s=300):
    """The operation once it reaches a terminal status."""
    return _poll(
        lambda: sd.get_operation(OperationId=operation_id)["Operation"],
        lambda op: op["Status"] in ("SUCCESS", "FAIL"),
        budget_s=budget_s,
        what=f"operation {operation_id} to finish",
    )


def _drop_namespace(sd, operation_id):
    """Delete the namespace a create operation made, whenever that operation finishes."""
    op = _operation(sd, operation_id)
    if op["Status"] != "SUCCESS":
        return
    ns_id = op["Targets"]["NAMESPACE"]
    last = None
    for attempt in range(10):
        try:
            gone = sd.delete_namespace(Id=ns_id)["OperationId"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NamespaceNotFound":
                return
            if code != "ResourceInUse":
                raise
            last = exc
            time.sleep(min(2 * 2**attempt, 20))
            continue
        assert _operation(sd, gone)["Status"] == "SUCCESS", f"deleting namespace {ns_id} did not succeed"
        return
    raise last


def _drop_service(sd, service_id):
    """Deregister what is left, then delete the service once no instance holds it."""
    last = None
    for attempt in range(10):
        try:
            for page in sd.get_paginator("list_instances").paginate(ServiceId=service_id):
                for inst in page["Instances"]:
                    _teardown(
                        lambda i=inst["Id"]: sd.deregister_instance(ServiceId=service_id, InstanceId=i),
                        "InstanceNotFound",
                    )()
            sd.delete_service(Id=service_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ServiceNotFound":
                return
            if code != "ResourceInUse":
                raise
            last = exc
            time.sleep(min(2 * 2**attempt, 20))
    raise last


def _encode_query(name, qtype):
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split("."))
    # Flags 0: a plain query with recursion not desired.
    return struct.pack(">HHHHHH", _QUERY_ID, 0, 1, 0, 0, 0) + qname + b"\0" + struct.pack(">HH", qtype, 1)


def _read_name(msg, pos):
    labels, end, hops = [], None, 0
    while True:
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            end = pos + 2 if end is None else end
            pos = ((size & 0x3F) << 8) | msg[pos + 1]
            hops += 1
            assert hops < 20, "compression pointers loop"
            continue
        if size == 0:
            return ".".join(labels).lower(), (pos + 1 if end is None else end)
        labels.append(msg[pos + 1 : pos + 1 + size].decode("ascii"))
        pos += 1 + size


def _parse(msg):
    """Header fields plus the answer section, with A rdata as dotted quads."""
    qid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    pos = 12
    for _ in range(qd):
        _, pos = _read_name(msg, pos)
        pos += 4
    answers = []
    for _ in range(an):
        name, pos = _read_name(msg, pos)
        rtype, _cls, ttl, length = struct.unpack(">HHIH", msg[pos : pos + 10])
        pos += 10
        rdata = ".".join(str(b) for b in msg[pos : pos + 4]) if rtype == _TYPE_A else None
        pos += length
        answers.append({"name": name, "type": rtype, "ttl": ttl, "rdata": rdata})
    return {
        "id": qid,
        "response": bool(flags & 0x8000),
        "authoritative": bool(flags & 0x0400),
        "truncated": bool(flags & 0x0200),
        "rcode": flags & 0xF,
        "answers": answers,
    }


def _vantage(ctx):
    """A function with a trust-only role and no VPC; returns the lambda client and its name."""
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    role = ctx.unique_name("sim2real-cmwgt-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": _SCENARIO}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-cmwgt-fn-")
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _RELAY_SRC)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn,
                Runtime="python3.12",
                Handler="index.handler",
                Role=role_arn,
                Code={"ZipFile": package.getvalue()},
                Timeout=30,
                Tags={"sim2real": _SCENARIO},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A role created moments ago may not be assumable yet.
            if (
                err["Code"] != "InvalidParameterValueException"
                or "cannot be assumed" not in err["Message"]
                or attempt == 9
            ):
                raise
            time.sleep(min(2 * 2**attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return lam, fn


def _ask(ctx, lam, fn, server, name):
    """Send one A query for ``name`` to ``server`` through the function and log it."""
    query = _encode_query(name, _TYPE_A)
    reply = None
    try:
        resp = lam.invoke(
            FunctionName=fn,
            Payload=json.dumps({"server": server, "query": base64.b64encode(query).decode()}).encode(),
        )
        body = json.loads(resp["Payload"].read())
        assert not resp.get("FunctionError"), f"the relay function failed to run: {body!r}"
        assert "reply" in body, f"the query to {server} got no reply: {body.get('error')!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="servicediscovery")
    return _parse(reply)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A service with the WEIGHTED routing policy is answered with one randomly chosen registered
    instance per query, where an otherwise identical default service answers with all of them.

    Reference: https://docs.aws.amazon.com/cloud-map/latest/api/API_DnsConfig.html
    """
    sd, r53 = ctx.client("servicediscovery"), ctx.client("route53")
    label = ctx.unique_name("sim2real-cmwgt-").lower().replace("_", "-")
    ns_name = f"{label}.example.test"
    created = sd.create_public_dns_namespace(
        Name=ns_name,
        CreatorRequestId=ctx.unique_name("sim2real-cr-"),
        Tags=[{"Key": "sim2real", "Value": _SCENARIO}],
    )["OperationId"]
    ctx.on_cleanup(lambda: _drop_namespace(sd, created))
    op = _operation(sd, created)
    assert op["Status"] == "SUCCESS", f"creating the namespace ended {op['Status']!r}: {op.get('ErrorCode')!r}"
    ns_id = op["Targets"]["NAMESPACE"]

    zone_id = sd.get_namespace(Id=ns_id)["Namespace"]["Properties"]["DnsProperties"]["HostedZoneId"]
    servers = r53.get_hosted_zone(Id=zone_id)["DelegationSet"]["NameServers"]
    assert len(servers) == 4, f"the namespace zone's delegation set holds {servers!r}, expected four name servers"

    def publish(name, policy):
        dns_config = {"DnsRecords": [{"Type": "A", "TTL": _TTL}]}
        if policy:
            dns_config["RoutingPolicy"] = policy
        service = sd.create_service(
            Name=name,
            NamespaceId=ns_id,
            DnsConfig=dns_config,
            Tags=[{"Key": "sim2real", "Value": _SCENARIO}],
        )["Service"]
        ctx.on_cleanup(lambda: _drop_service(sd, service["Id"]))
        for n, address in enumerate(_ADDRESSES):
            reg = sd.register_instance(
                ServiceId=service["Id"], InstanceId=f"inst-{n}", Attributes={"AWS_INSTANCE_IPV4": address}
            )["OperationId"]
            assert _operation(sd, reg)["Status"] == "SUCCESS", f"registering {name} instance {n} did not succeed"
        return service

    weighted = publish("weighted", "WEIGHTED")
    default = publish("everyone", None)
    stored = sd.get_service(Id=weighted["Id"])["Service"]["DnsConfig"]["RoutingPolicy"]
    assert stored == "WEIGHTED", f"the weighted service reports RoutingPolicy {stored!r}"
    stored = sd.get_service(Id=default["Id"])["Service"]["DnsConfig"]["RoutingPolicy"]
    assert stored == "MULTIVALUE", f"the default service reports RoutingPolicy {stored!r}"

    lam, fn = _vantage(ctx)

    def ask(service_label):
        return _ask(ctx, lam, fn, servers[0], f"{service_label}.{ns_name}")

    everyone = _poll(
        lambda: ask("everyone"),
        lambda parsed: parsed["rcode"] == 0 and len(parsed["answers"]) == len(_ADDRESSES),
        budget_s=180,
        what="the default service to be answered with both registered addresses",
    )
    assert sorted(a["rdata"] for a in everyone["answers"]) == sorted(_ADDRESSES), (
        f"the default service answered {everyone['answers']!r}, expected both of {_ADDRESSES!r}"
    )

    first = _poll(
        lambda: ask("weighted"),
        lambda parsed: parsed["rcode"] == 0 and parsed["answers"],
        budget_s=120,
        what="the weighted service to be answered",
    )
    replies = [first]
    while {r["answers"][0]["rdata"] for r in replies} != set(_ADDRESSES) and len(replies) < _MAX_QUERIES:
        replies.append(ask("weighted"))
    for reply in replies:
        assert reply["rcode"] == 0 and reply["authoritative"], f"expected an authoritative answer, got {reply!r}"
        values = [a["rdata"] for a in reply["answers"]]
        assert len(values) == 1 and values[0] in _ADDRESSES, (
            f"a weighted answer must hold one registered address of {_ADDRESSES!r}, got {values!r}"
        )
    seen = sorted({r["answers"][0]["rdata"] for r in replies})
    assert seen == sorted(_ADDRESSES), (
        f"{len(replies)} weighted queries were answered only with {seen!r}, expected each of {_ADDRESSES!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
