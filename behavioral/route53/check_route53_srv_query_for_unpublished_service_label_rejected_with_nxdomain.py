"""route53-srv-query-for-unpublished-service-label-rejected-with-nxdomain."""
from __future__ import annotations

import base64
import io
import json
import struct
import time
import zipfile
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route53-srv-query-for-unpublished-service-label-rejected-with-nxdomain"
GROUP = "resource-record-sets"
SERVICES = ["route53"]


# The relay is a plain Lambda function outside any VPC: it forwards one query over TCP port 53 to
# a zone's own name server and returns the reply bytes; every assertion stays in the check.
_RELAY_SRC = '''\
import base64
import socket


def _read_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("closed after %d of %d bytes" % (len(data), n))
        data += chunk
    return data


def handler(event, context):
    try:
        addr = socket.gethostbyname(event["server"])
        msg = base64.b64decode(event["query"])
        with socket.create_connection((addr, 53), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(len(msg).to_bytes(2, "big") + msg)
            size = int.from_bytes(_read_exact(sock, 2), "big")
            return {"reply": base64.b64encode(_read_exact(sock, size)).decode()}
    except Exception as exc:
        return {"error": type(exc).__name__ + ": " + str(exc)}
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_QTYPES = {"A": 1, "SOA": 6, "MX": 15, "AAAA": 28, "SRV": 33}


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, ready, what, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last value {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _deploy_relay(ctx):
    """A relay function with a trust-only role; returns (lambda client, function name)."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    role_name = ctx.unique_name("sim2real-dnsrole-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _RELAY_SRC)
    fn = ctx.unique_name("sim2real-dnsfn-")
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, Timeout=20, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(3 * (attempt + 1))  # a new role is not yet assumable by Lambda
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return lam, fn


def _make_zone(ctx, r53):
    """A public zone with its record cleanup registered; returns (zone id, apex name, servers)."""
    apex = f"{ctx.unique_name('sim2real-dns-')}.example.test."
    made = r53.create_hosted_zone(
        Name=apex, CallerReference=ctx.unique_name("ref-"),
        HostedZoneConfig={"PrivateZone": False},
    )
    zone_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop_zone(r53, zone_id), "NoSuchHostedZone"))
    r53.change_tags_for_resource(
        ResourceType="hostedzone", ResourceId=zone_id.rsplit("/", 1)[-1],
        AddTags=[{"Key": "sim2real", "Value": CHECK}],
    )
    return zone_id, apex, made["DelegationSet"]["NameServers"]


def _drop_zone(r53, zone_id):
    sets = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        sets.extend(s for s in page["ResourceRecordSets"] if s["Type"] not in ("NS", "SOA"))
    if sets:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": s} for s in sets]},
        )
    r53.delete_hosted_zone(Id=zone_id)


def _publish(r53, zone_id, rrsets):
    """UPSERT every record set in one batch and wait until the change is INSYNC."""
    change_id = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "UPSERT", "ResourceRecordSet": s} for s in rrsets]},
    )["ChangeInfo"]["Id"]
    return _poll(lambda: r53.get_change(Id=change_id)["ChangeInfo"]["Status"],
                 lambda status: status == "INSYNC", "INSYNC")


def _name_at(msg, pos):
    """A possibly compressed name at ``pos``: (lower-case name with trailing dot, next offset)."""
    labels, resume = [], None
    for _ in range(64):
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            resume = pos + 2 if resume is None else resume
            pos = ((size & 0x3F) << 8) | msg[pos + 1]
        elif size == 0:
            return ".".join(labels).lower() + ".", pos + 1 if resume is None else resume
        else:
            labels.append(msg[pos + 1:pos + 1 + size].decode("ascii"))
            pos += 1 + size
    raise AssertionError("a DNS name in the reply never terminates")


def _section(msg, pos, count):
    rows = []
    for _ in range(count):
        owner, pos = _name_at(msg, pos)
        rtype, _klass, ttl, size = struct.unpack(">HHIH", msg[pos:pos + 10])
        pos += 10
        rows.append({"owner": owner, "type": rtype, "ttl": ttl, "at": pos,
                     "rdata": msg[pos:pos + size]})
        pos += size
    return rows, pos


def _ask(ctx, lam, fn, server, name, qtype):
    """Send one recursion-off query to ``server`` through the relay; return the parsed reply."""
    labels = name.rstrip(".").split(".")
    question = b"".join(bytes([len(x)]) + x.encode("ascii") for x in labels) + b"\0"
    query = (struct.pack(">HHHHHH", zlib.crc32(name.encode()) & 0xFFFF, 0, 1, 0, 0, 0)
             + question + struct.pack(">HH", _QTYPES[qtype], 1))
    reply = None
    try:
        resp = lam.invoke(
            FunctionName=fn,
            Payload=json.dumps({"server": server,
                                "query": base64.b64encode(query).decode()}).encode())
        body = json.loads(resp["Payload"].read())
        assert "FunctionError" not in resp, f"relay function failed: {body!r}"
        assert "reply" in body, f"relay could not complete the {qtype} query for {name}: {body!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="route53")
    qid, flags, qdcount, ancount, nscount, _arcount = struct.unpack(">HHHHHH", reply[:12])
    assert qid == struct.unpack(">H", query[:2])[0], f"reply id {qid} is not the query's"
    pos = 12
    for _ in range(qdcount):
        pos = _name_at(reply, pos)[1] + 4
    answers, pos = _section(reply, pos, ancount)
    authority, _pos = _section(reply, pos, nscount)
    return {"rcode": flags & 15, "aa": bool(flags & 0x400), "answers": answers,
            "authority": authority, "msg": reply}


def _soa_owners(reply):
    return sorted(r["owner"] for r in reply["authority"] if r["type"] == _QTYPES["SOA"])


_WRITTEN = ["10 60 5060 sip-a.example.com.", "20 40 65535 sip-b.example.com"]
_TTL = 79


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An SRV query for a service label the zone never published answers NXDOMAIN, authoritatively
    with the zone's SOA, while the published label answers with each priority, weight, port, target.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/ResourceRecordTypes.html
    """
    r53 = ctx.client("route53")
    lam, fn = _deploy_relay(ctx)
    zone_id, apex, servers = _make_zone(ctx, r53)
    published, unpublished = f"_sip._tcp.{apex}", f"_sip._udp.{apex}"
    status = _publish(r53, zone_id, [
        {"Name": published, "Type": "SRV", "TTL": _TTL,
         "ResourceRecords": [{"Value": v} for v in _WRITTEN]},
    ])
    assert status == "INSYNC", f"the change ended as {status!r}"

    server = sorted(servers)[0]
    control = _poll(lambda: _ask(ctx, lam, fn, server, published, "SRV"),
                    lambda a: a["answers"], "an SRV answer")
    assert control["rcode"] == 0 and control["aa"] is True, (
        f"SRV query for the published label: rcode {control['rcode']!r}, aa {control['aa']!r}"
    )
    types = {r["type"] for r in control["answers"]}
    assert types == {33}, f"the answer section held record types {sorted(types)!r}, not only SRV"
    served = sorted(
        struct.unpack(">HHH", r["rdata"][:6]) + (_name_at(control["msg"], r["at"] + 6)[0],)
        for r in control["answers"]
    )
    assert served == [(10, 60, 5060, "sip-a.example.com."), (20, 40, 65535, "sip-b.example.com.")], (
        f"served (priority, weight, port, target) tuples {served!r} for written values {_WRITTEN!r}"
    )
    ttls = {r["ttl"] for r in control["answers"]}
    assert ttls == {_TTL}, f"served TTLs {sorted(ttls)!r}, wrote {_TTL}"

    missing = _ask(ctx, lam, fn, server, unpublished, "SRV")
    assert missing["rcode"] == 3, (
        f"SRV query for the unpublished label had rcode {missing['rcode']!r}, expected NXDOMAIN (3)"
    )
    assert missing["answers"] == [], f"NXDOMAIN carried {len(missing['answers'])} answer(s)"
    assert missing["aa"] is True, "the NXDOMAIN answer did not set the AA bit"
    assert _soa_owners(missing) == [apex], (
        f"the NXDOMAIN answer carried SOA owners {_soa_owners(missing)!r} in authority, expected the apex"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
