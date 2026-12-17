"""route53-ip-based-query-from-a-subnet-in-no-location-without-a-default-rejected-with-nodata."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route53-ip-based-query-from-a-subnet-in-no-location-without-a-default-rejected-with-nodata"
GROUP = "resource-record-sets"
SERVICES = ["route53"]

# Forwarder code run inside Lambda: one DNS message out over TCP/53, the raw reply back.
_FORWARDER = '''\
import base64
import socket


def _take(conn, want):
    buf = bytearray()
    while len(buf) < want:
        part = conn.recv(want - len(buf))
        if not part:
            raise EOFError("peer closed after %d of %d bytes" % (len(buf), want))
        buf.extend(part)
    return bytes(buf)


def handler(event, context):
    try:
        wire = base64.b64decode(event["message"])
        target = socket.gethostbyname(event["nameserver"])
        with socket.create_connection((target, 53), timeout=6) as conn:
            conn.settimeout(6)
            conn.sendall(len(wire).to_bytes(2, "big") + wire)
            length = int.from_bytes(_take(conn, 2), "big")
            return {"answer": base64.b64encode(_take(conn, length)).decode()}
    except Exception as exc:
        return {"failure": "%s: %s" % (type(exc).__name__, exc)}
'''

_ASSUME_BY_LAMBDA = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

# Location blocks and answers are all documentation ranges (RFC 5737).
_EAST_BLOCK, _WEST_BLOCK = "192.0.2.0/24", "198.51.100.0/24"
_EAST_IP, _WEST_IP, _DEFAULT_IP = "203.0.113.21", "203.0.113.22", "203.0.113.23"
_UNMAPPED_SUBNET = "203.0.113.0/24"


def _gone_ok(undo, *absent_codes):
    """Cleanup that treats only the listed not-found codes as already deleted."""
    def _do():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise
    return _do


def _wait_for(read, accept, label, limit_s=150.0):
    """Re-read until ``accept`` holds; raise naming the last value at the deadline."""
    stop = time.monotonic() + limit_s
    pause = 0.5
    while True:
        seen = read()
        if accept(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached within {limit_s}s, last {seen!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _forwarder(ctx):
    """Create the DNS forwarding function under a role that grants nothing."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-r53ip-role-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME_BY_LAMBDA),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-r53ip-fn-")
    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/lambda/{name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("forward.py", _FORWARDER)
    for attempt in range(8):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.12", Role=arn,
                                Handler="forward.handler", Code={"ZipFile": archive.getvalue()},
                                Timeout=25, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A just-created role can be refused as not assumable for a few seconds.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(2 + 2 * attempt)
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=name),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return lam, name


def _drop_log_group(logs, group, clean_reads=3, limit_s=120.0):
    """Delete the function's log group until several reads in a row find it absent."""
    stop = time.monotonic() + limit_s
    clean = 0
    while clean < clean_reads:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < clean_reads:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {group} kept reappearing for {limit_s}s")
            time.sleep(2)


def _collection(ctx, r53):
    """A CIDR collection holding the east and west locations; returns its id."""
    made = r53.create_cidr_collection(Name=ctx.unique_name("sim2real-r53ip-"),
                                      CallerReference=ctx.unique_name("cidr-"))
    cid = made["Collection"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: _empty_collection(r53, cid),
                            "NoSuchCidrCollectionException"))
    r53.change_cidr_collection(Id=cid, Changes=[
        {"LocationName": "east", "Action": "PUT", "CidrList": [_EAST_BLOCK]},
        {"LocationName": "west", "Action": "PUT", "CidrList": [_WEST_BLOCK]},
    ])
    return cid


def _empty_collection(r53, cid):
    places = [loc["LocationName"]
              for page in r53.get_paginator("list_cidr_locations").paginate(CollectionId=cid)
              for loc in page["CidrLocations"]]
    if places:
        r53.change_cidr_collection(Id=cid, Changes=[
            {"LocationName": p, "Action": "DELETE_IF_EXISTS",
             "CidrList": [b["CidrBlock"] for page in r53.get_paginator("list_cidr_blocks")
                          .paginate(CollectionId=cid, LocationName=p)
                          for b in page["CidrBlocks"]]}
            for p in places])
    r53.delete_cidr_collection(Id=cid)


def _zone(ctx, r53):
    """A public zone under a reserved name; returns (id, apex, its name servers)."""
    apex = f"{ctx.unique_name('sim2real-r53ip-')}.example.test."
    made = r53.create_hosted_zone(Name=apex, CallerReference=ctx.unique_name("zone-"),
                                  HostedZoneConfig={"PrivateZone": False,
                                                    "Comment": "sim2real ip-based routing"})
    zid = made["HostedZone"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: _remove_zone(r53, zid), "NoSuchHostedZone"))
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zid.split("/")[-1],
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])
    return zid, apex, made["DelegationSet"]["NameServers"]


def _remove_zone(r53, zid):
    extra = [s for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zid)
             for s in page["ResourceRecordSets"] if s["Type"] not in ("SOA", "NS")]
    if extra:
        r53.change_resource_record_sets(HostedZoneId=zid, ChangeBatch={
            "Changes": [{"Action": "DELETE", "ResourceRecordSet": s} for s in extra]})
    r53.delete_hosted_zone(Id=zid)


def _ip_record(name, cid, location, value):
    return {"Name": name, "Type": "A", "TTL": 30, "SetIdentifier": f"loc-{location.strip('*') or 'any'}",
            "CidrRoutingConfig": {"CollectionId": cid, "LocationName": location},
            "ResourceRecords": [{"Value": value}]}


def _encode_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\x00"


def _query(name, subnet, ident):
    """An A query, recursion off, carrying an EDNS0 client-subnet option for ``subnet``."""
    net = ipaddress.ip_network(subnet)
    prefix = net.prefixlen
    addr = net.network_address.packed[: (prefix + 7) // 8]
    option = struct.pack(">HHHBB", 8, 4 + len(addr), 1, prefix, 0) + addr
    opt_rr = b"\x00" + struct.pack(">HHIH", 41, 1232, 0, len(option)) + option
    head = struct.pack(">HHHHHH", ident, 0x0000, 1, 0, 0, 1)
    return head + _encode_name(name) + struct.pack(">HH", 1, 1) + opt_rr


def _skip_name(msg, at):
    while True:
        size = msg[at]
        if size & 0xC0 == 0xC0:
            return at + 2
        if size == 0:
            return at + 1
        at += 1 + size


def _decode(msg):
    """Header bits, RCODE, the A addresses answered and the (owner, type) authority rows."""
    ident, flags, qd, an, ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    at = 12
    for _ in range(qd):
        at = _skip_name(msg, at) + 4
    addresses = []
    for _ in range(an):
        at = _skip_name(msg, at)
        rtype, _klass, _ttl, size = struct.unpack(">HHIH", msg[at:at + 10])
        at += 10
        if rtype == 1:
            addresses.append(str(ipaddress.IPv4Address(msg[at:at + size])))
        at += size
    authority = []
    for _ in range(ns):
        start = at
        at = _skip_name(msg, at)
        rtype, _klass, _ttl, size = struct.unpack(">HHIH", msg[at:at + 10])
        authority.append((_owner(msg, start), rtype))
        at += 10 + size
    return {"id": ident, "aa": bool(flags & 0x0400), "qr": bool(flags & 0x8000),
            "rcode": flags & 0x000F, "a": sorted(addresses), "authority": authority}


def _owner(msg, at):
    """The lower-cased owner name at ``at``, following compression pointers."""
    parts = []
    for _ in range(128):
        size = msg[at]
        if size & 0xC0 == 0xC0:
            at = ((size & 0x3F) << 8) | msg[at + 1]
        elif size == 0:
            return ".".join(parts).lower() + "."
        else:
            parts.append(msg[at + 1:at + 1 + size].decode("ascii"))
            at += 1 + size
    raise AssertionError("an owner name in the reply has no end")


def _ask(ctx, lam, fn, server, name, subnet, ident):
    """Send one query through the forwarder, logging it with its reply."""
    message, reply = _query(name, subnet, ident), None
    try:
        out = lam.invoke(FunctionName=fn, Payload=json.dumps(
            {"nameserver": server, "message": base64.b64encode(message).decode()}).encode())
        body = json.loads(out["Payload"].read())
        assert "FunctionError" not in out and "answer" in body, (
            f"the forwarder could not reach {server} for {name}: {body!r}")
        reply = base64.b64decode(body["answer"])
    finally:
        ctx.dns_exchange(message, reply, vantage="function", service="route53")
    return _decode(reply)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:native",
      "plane:data")
def run(ctx) -> None:
    """With no '*' default, a subnet in no CIDR location is answered NODATA (NOERROR, no A, the
    apex SOA) while a mapped subnet keeps its record; adding the default then answers it.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/routing-policy-ipbased.html
    """
    r53 = ctx.client("route53")
    lam, fn = _forwarder(ctx)
    cid = _collection(ctx, r53)
    zid, apex, servers = _zone(ctx, r53)
    name = f"edge.{apex}"
    server = servers[0]

    def _publish(changes):
        change = r53.change_resource_record_sets(
            HostedZoneId=zid, ChangeBatch={"Changes": changes})["ChangeInfo"]["Id"]
        _wait_for(lambda: r53.get_change(Id=change)["ChangeInfo"]["Status"],
                  lambda s: s == "INSYNC", f"change {change} INSYNC", limit_s=240.0)

    _publish([
        {"Action": "CREATE", "ResourceRecordSet": _ip_record(name, cid, "east", _EAST_IP)},
        {"Action": "CREATE", "ResourceRecordSet": _ip_record(name, cid, "west", _WEST_IP)},
    ])
    east = _wait_for(lambda: _ask(ctx, lam, fn, server, name, _EAST_BLOCK, 0x2B01),
                     lambda r: r["a"] == [_EAST_IP],
                     f"{name} answered with the east record for {_EAST_BLOCK}")
    assert east["aa"] and east["rcode"] == 0, f"positive control header: {east!r}"

    unmatched = _ask(ctx, lam, fn, server, name, _UNMAPPED_SUBNET, 0x2B02)
    assert unmatched["rcode"] == 0, (
        f"the name exists, so a subnet in no location must get NOERROR, not RCODE "
        f"{unmatched['rcode']}: {unmatched!r}")
    assert unmatched["a"] == [], (
        f"with no '*' default, subnet {_UNMAPPED_SUBNET} must get no A record, never a "
        f"sibling's: {unmatched!r}")
    assert unmatched["aa"] and unmatched["authority"] == [(apex, 6)], (
        f"the empty answer must be authoritative and carry only the apex SOA: {unmatched!r}")
    west = _ask(ctx, lam, fn, server, name, _WEST_BLOCK, 0x2B03)
    assert west["a"] == [_WEST_IP], f"the west subnet must keep its record: {west!r}"

    _publish([{"Action": "CREATE",
               "ResourceRecordSet": _ip_record(name, cid, "*", _DEFAULT_IP)}])
    restored = _wait_for(lambda: _ask(ctx, lam, fn, server, name, _UNMAPPED_SUBNET, 0x2B04),
                         lambda r: r["a"] == [_DEFAULT_IP],
                         f"{name} answered with the '*' default for {_UNMAPPED_SUBNET}")
    assert restored["aa"] and restored["rcode"] == 0, f"restored answer header: {restored!r}"
    assert (apex, 6) not in restored["authority"], (
        f"an answered query carries no negative-answer SOA: {restored!r}")
    again = _ask(ctx, lam, fn, server, name, _EAST_BLOCK, 0x2B05)
    assert again["a"] == [_EAST_IP], (
        f"adding the default must not change the mapped answer: {again!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
