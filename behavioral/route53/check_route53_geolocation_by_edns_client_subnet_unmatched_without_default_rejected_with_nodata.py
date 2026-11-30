"""route53-geolocation-by-edns-client-subnet-unmatched-without-default-rejected-with-nodata."""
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

CHECK = "route53-geolocation-by-edns-client-subnet-unmatched-without-default-rejected-with-nodata"
GROUP = "resource-record-sets"
SERVICES = ["route53"]

# One function outside any VPC carries each DNS message over TCP 53 to the name server it is
# given and hands back the raw reply; it decides nothing.
_FORWARDER = '''\
import base64
import socket


def _take(conn, count):
    got = b""
    while len(got) < count:
        piece = conn.recv(count - len(got))
        if not piece:
            raise ConnectionError("stream ended after %d of %d bytes" % (len(got), count))
        got += piece
    return got


def handler(event, context):
    try:
        message = base64.b64decode(event["message"])
        host = socket.gethostbyname(event["server"])
        with socket.create_connection((host, 53), timeout=5) as conn:
            conn.settimeout(5)
            conn.sendall(len(message).to_bytes(2, "big") + message)
            length = int.from_bytes(_take(conn, 2), "big")
            return {"reply": base64.b64encode(_take(conn, length)).decode()}
    except Exception as exc:
        return {"failure": "%s: %s" % (type(exc).__name__, exc)}
'''

_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

# real-data: client subnets Route 53 maps to a country; nothing in them is contacted.
#   NL  193.0.0.0/24   RIPE NCC's own network (RIPE NCC registry, Amsterdam)
#   AU  202.12.29.0/24 APNIC's own network (APNIC registry, Brisbane)
# 198.51.100.0/24 is documentation space that maps to no country.
_NL_SUBNET, _AU_SUBNET, _NOWHERE_SUBNET = "193.0.0.0", "202.12.29.0", "198.51.100.0"
_NL_ADDR, _AU_ADDR, _FALLBACK_ADDR = "192.0.2.41", "192.0.2.42", "192.0.2.43"

_TYPE_A, _TYPE_SOA, _TYPE_OPT, _OPTION_ECS = 1, 6, 41, 8


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise if it keeps coming back."""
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


# ---- DNS wire format ---------------------------------------------------------------------------


def _encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def _a_query(qid, name, client_subnet):
    """An A question with RD clear and an OPT record carrying an IPv4 /24 client subnet."""
    header = struct.pack("!HHHHHH", qid, 0, 1, 0, 0, 1)
    question = _encode_name(name) + struct.pack("!HH", _TYPE_A, 1)
    address = ipaddress.IPv4Address(client_subnet).packed[:3]
    ecs = struct.pack("!HBB", 1, 24, 0) + address
    option = struct.pack("!HH", _OPTION_ECS, len(ecs)) + ecs
    opt_rr = b"\x00" + struct.pack("!HHIH", _TYPE_OPT, 1232, 0, len(option)) + option
    return header + question + opt_rr


def _read_name(buf, pos):
    """The owner name at ``pos`` (compression pointers followed) and the offset just past it."""
    labels, end, hops = [], None, 0
    while True:
        size = buf[pos]
        if size & 0xC0 == 0xC0:
            if end is None:
                end = pos + 2
            pos = ((size & 0x3F) << 8) | buf[pos + 1]
            hops += 1
            if hops > 32:
                raise AssertionError("DNS reply has a compression pointer loop")
            continue
        if size == 0:
            return ".".join(labels).lower() + ".", (end if end is not None else pos + 1)
        labels.append(buf[pos + 1:pos + 1 + size].decode("ascii"))
        pos += 1 + size


def _parse_reply(buf):
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", buf[:12])
    pos = 12
    for _ in range(qd):
        _, pos = _read_name(buf, pos)
        pos += 4
    sections = []
    for count in (an, ns, ar):
        records = []
        for _ in range(count):
            owner, pos = _read_name(buf, pos)
            rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", buf[pos:pos + 10])
            pos += 10
            records.append({"name": owner, "type": rtype, "class": rclass, "ttl": ttl,
                            "rdata": buf[pos:pos + rdlen]})
            pos += rdlen
        sections.append(records)
    return {"id": qid, "rcode": flags & 0x000F, "aa": bool(flags & 0x0400),
            "answer": sections[0], "authority": sections[1], "additional": sections[2]}


def _ecs_echo(reply):
    """(family, source prefix, address bytes) of the client-subnet option the reply carries."""
    for rr in reply["additional"]:
        if rr["type"] != _TYPE_OPT:
            continue
        data, pos = rr["rdata"], 0
        while pos + 4 <= len(data):
            code, length = struct.unpack("!HH", data[pos:pos + 4])
            body = data[pos + 4:pos + 4 + length]
            if code == _OPTION_ECS:
                family, source, _scope = struct.unpack("!HBB", body[:4])
                return family, source, body[4:]
            pos += 4 + length
    return None


def _a_values(reply):
    return sorted(str(ipaddress.IPv4Address(rr["rdata"])) for rr in reply["answer"]
                  if rr["type"] == _TYPE_A)


# ---- resources ---------------------------------------------------------------------------------


def _forwarder(ctx):
    """A trust-only role and the forwarding function; returns a callable sending one message."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-geoecs-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-geoecs-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("forwarder.py", _FORWARDER)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="forwarder.handler",
                Role=role_arn, Code={"ZipFile": archive.getvalue()}, Timeout=20,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A role created moments ago is not yet assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    def send(message, server):
        out = lam.invoke(FunctionName=fn, Payload=json.dumps(
            {"message": base64.b64encode(message).decode(), "server": server}).encode())
        body = json.loads(out["Payload"].read())
        if "reply" not in body:
            raise AssertionError(f"the query to the zone's name server got no reply: {body!r}")
        return base64.b64decode(body["reply"])

    return send


def _empty_and_delete_zone(r53, zone_id):
    extra = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        extra += [s for s in page["ResourceRecordSets"] if s["Type"] not in ("NS", "SOA")]
    if extra:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={
            "Changes": [{"Action": "DELETE", "ResourceRecordSet": s} for s in extra]})
    r53.delete_hosted_zone(Id=zone_id)


def _await_insync(r53, change_id):
    deadline = time.monotonic() + 180
    while r53.get_change(Id=change_id)["ChangeInfo"]["Status"] != "INSYNC":
        if time.monotonic() > deadline:
            raise AssertionError(f"change {change_id!r} not INSYNC within 180s")
        time.sleep(2)


def _geo_set(name, set_id, country, value):
    return {"Name": name, "Type": "A", "TTL": 60, "SetIdentifier": set_id,
            "GeoLocation": {"CountryCode": country}, "ResourceRecords": [{"Value": value}]}


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A zone's name server answers a geolocation name by the query's EDNS client subnet, echoing it;
    a subnet no record matches gets the '*' default, and with no default it is refused with NODATA
    (NOERROR, no answer, the zone's SOA), while matched subnets keep their records.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/routing-policy-geo.html
    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/routing-policy-edns0.html
    """
    r53 = ctx.client("route53")
    send = _forwarder(ctx)

    apex = f"{ctx.unique_name('sim2real-geoecs-').lower()}.example.test."
    zone = r53.create_hosted_zone(
        Name=apex, CallerReference=ctx.unique_name("geoecs-ref-"),
        HostedZoneConfig={"PrivateZone": False, "Comment": "sim2real geolocation client subnet"})
    zone_id = zone["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_zone(r53, zone_id), "NoSuchHostedZone"))
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id.split("/")[-1],
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])
    server = sorted(zone["DelegationSet"]["NameServers"])[0]

    name = f"edge.{apex}"
    fallback = _geo_set(name, "fallback", "*", _FALLBACK_ADDR)
    _await_insync(r53, r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={
        "Changes": [{"Action": "CREATE", "ResourceRecordSet": s} for s in (
            _geo_set(name, "nl", "NL", _NL_ADDR), _geo_set(name, "au", "AU", _AU_ADDR), fallback)]
    })["ChangeInfo"]["Id"])

    sent = [0]

    def ask(subnet):
        sent[0] += 1
        query, raw = _a_query(sent[0], name, subnet), None
        try:
            raw = send(query, server)
        finally:
            ctx.dns_exchange(query, raw, vantage="function", service="route53")
        reply = _parse_reply(raw)
        assert reply["id"] == sent[0], f"reply id {reply['id']} answers another query"
        return reply

    def ask_until(subnet, ready, what):
        for _ in range(20):
            reply = ask(subnet)
            if ready(reply):
                return reply
            time.sleep(2)
        raise AssertionError(f"{what} not observed in 20 queries; last reply {reply!r}")

    nl = ask_until(_NL_SUBNET, lambda r: _a_values(r) == [_NL_ADDR],
                   f"the NL record for client subnet {_NL_SUBNET}/24")
    au, nowhere = ask(_AU_SUBNET), ask(_NOWHERE_SUBNET)

    assert nl["rcode"] == 0 and nl["aa"], f"NL answer rcode={nl['rcode']} aa={nl['aa']}"
    assert _ecs_echo(nl) == (1, 24, bytes([193, 0, 0])), (
        f"the reply must echo the query's client subnet (IPv4, /24, 193.0.0): {_ecs_echo(nl)!r}")
    assert _a_values(au) == [_AU_ADDR], (
        f"client subnet {_AU_SUBNET}/24 must get the AU record, got {_a_values(au)!r}")
    assert _a_values(nowhere) == [_FALLBACK_ADDR], (
        f"client subnet {_NOWHERE_SUBNET}/24 matches no country and must get the '*' default, "
        f"got {_a_values(nowhere)!r}")

    # Remove only the default: the unmatched subnet now has no record to receive.
    _await_insync(r53, r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={
        "Changes": [{"Action": "DELETE", "ResourceRecordSet": fallback}]})["ChangeInfo"]["Id"])
    refused = ask_until(_NOWHERE_SUBNET, lambda r: not r["answer"],
                        f"an empty answer for client subnet {_NOWHERE_SUBNET}/24")
    assert (refused["rcode"], refused["aa"]) == (0, True), (
        f"an unmatched subnet with no default must get an authoritative NOERROR (NODATA), not "
        f"NXDOMAIN: rcode={refused['rcode']} aa={refused['aa']}")
    soa = [(rr["name"], rr["type"]) for rr in refused["authority"]]
    assert soa == [(apex, _TYPE_SOA)], f"the NODATA authority must be the zone's SOA, got {soa!r}"
    kept = ask(_NL_SUBNET)
    assert _a_values(kept) == [_NL_ADDR], (
        f"removing the default must leave the NL answer in place, got {_a_values(kept)!r}")
    sets = [s for page in r53.get_paginator("list_resource_record_sets").paginate(
        HostedZoneId=zone_id) for s in page["ResourceRecordSets"]]
    left = sorted(s["SetIdentifier"] for s in sets if s["Name"] == name and s["Type"] == "A")
    assert left == ["au", "nl"], f"only the default may be gone from the group, got {left!r}"

    # Restore the default: the same query is answered again.
    _await_insync(r53, r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={
        "Changes": [{"Action": "CREATE", "ResourceRecordSet": fallback}]})["ChangeInfo"]["Id"])
    restored = ask_until(_NOWHERE_SUBNET, lambda r: bool(r["answer"]),
                         f"an answer for client subnet {_NOWHERE_SUBNET}/24 once the default is back")
    assert _a_values(restored) == [_FALLBACK_ADDR], (
        f"with the default restored the unmatched subnet must get it, got {_a_values(restored)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
