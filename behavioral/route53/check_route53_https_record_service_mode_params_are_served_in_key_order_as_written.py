"""route53-https-record-service-mode-params-are-served-in-key-order-as-written."""
from __future__ import annotations

import base64
import io
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route53-https-record-service-mode-params-are-served-in-key-order-as-written"
GROUP = "resource-record-sets"
SERVICES = ["route53"]

# Forwards one DNS message over TCP 53 to the named server and hands back the raw reply bytes.
_FORWARDER = '''\
import base64
import socket


def _take(conn, size):
    buf = b""
    while len(buf) < size:
        part = conn.recv(size - len(buf))
        if not part:
            raise EOFError("peer closed after %d of %d bytes" % (len(buf), size))
        buf += part
    return buf


def handler(event, context):
    try:
        wire = base64.b64decode(event["message"])
        host = socket.gethostbyname(event["nameserver"])
        with socket.create_connection((host, 53), timeout=6) as conn:
            conn.settimeout(6)
            conn.sendall(struct_len(wire) + wire)
            length = int.from_bytes(_take(conn, 2), "big")
            return {"answer": base64.b64encode(_take(conn, length)).decode()}
    except Exception as exc:
        return {"failure": "%s: %s" % (type(exc).__name__, exc)}


def struct_len(wire):
    return len(wire).to_bytes(2, "big")
'''

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "lambda.amazonaws.com"}}],
})
_TYPE_HTTPS = 65


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, ok, what, budget_s):
    """Re-read until ``ok(value)``, pausing at most 2 s; raises with the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 0.5
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(2.0, pause * 2)


def _forwarder(ctx):
    """A Lambda function outside any VPC whose role carries only its trust policy."""
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    role = ctx.unique_name("sim2real-r53hs-role-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("relay.py", _FORWARDER)
    name = ctx.unique_name("sim2real-r53hs-fn-")
    for attempt in range(8):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.12", Handler="relay.handler",
                                Role=arn, Code={"ZipFile": blob.getvalue()}, Timeout=15,
                                MemorySize=128, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # a role this new may not be assumable by Lambda yet
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(2 + 2 * attempt)
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return lam, name


def _clear_zone(r53, zone_id):
    """Delete every record the check added, then the zone itself."""
    extra = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        extra += [rr for rr in page["ResourceRecordSets"] if rr["Type"] not in ("NS", "SOA")]
    if extra:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
            {"Action": "DELETE", "ResourceRecordSet": rr} for rr in extra]})
    r53.delete_hosted_zone(Id=zone_id)


def _apply(r53, zone_id, changes, budget_s=240.0):
    """Submit one change batch and wait until Route 53 reports it INSYNC."""
    change = r53.change_resource_record_sets(HostedZoneId=zone_id,
                                             ChangeBatch={"Changes": changes})["ChangeInfo"]
    _wait_for(lambda: r53.get_change(Id=change["Id"])["ChangeInfo"]["Status"],
              lambda s: s == "INSYNC", f"change {change['Id']} INSYNC", budget_s)


def _encode(qname, qtype, ident):
    """A DNS query with recursion off for ``qname``/``qtype``."""
    out = struct.pack(">HHHHHH", ident, 0, 1, 0, 0, 0)
    for label in qname.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00" + struct.pack(">HH", qtype, 1)


def _name(msg, pos):
    """(dotted name, offset after it), following compression pointers."""
    labels, end = [], None
    while True:
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            if end is None:
                end = pos + 2
            pos = ((size & 0x3F) << 8) | msg[pos + 1]
            continue
        if size == 0:
            return ".".join(labels) + ".", (end if end is not None else pos + 1)
        labels.append(msg[pos + 1:pos + 1 + size].decode())
        pos += 1 + size


def _decode(msg):
    """Header flags, RCODE and the answer section as (owner, type, rdata) tuples."""
    ident, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    pos = 12
    for _ in range(qd):
        _q, pos = _name(msg, pos)
        pos += 4
    answers = []
    for _ in range(an):
        owner, pos = _name(msg, pos)
        rtype, _cls, _ttl, size = struct.unpack(">HHIH", msg[pos:pos + 10])
        pos += 10
        answers.append((owner, rtype, msg[pos:pos + size]))
        pos += size
    return {"id": ident, "aa": bool(flags & 0x0400), "rcode": flags & 0x000F, "answers": answers}


class _Asker:
    """Sends queries through the forwarder and logs each exchange."""

    def __init__(self, ctx, lam, fn):
        self.ctx, self.lam, self.fn, self.sent = ctx, lam, fn, 0

    def ask(self, server, qname, qtype):
        self.sent += 1
        query = _encode(qname, qtype, 0x2100 + self.sent)
        reply = None
        try:
            out = self.lam.invoke(FunctionName=self.fn, Payload=json.dumps({
                "message": base64.b64encode(query).decode(), "nameserver": server}))
            body = json.loads(out["Payload"].read())
            assert "answer" in body, f"the forwarder got no reply from {server}: {body!r}"
            reply = base64.b64decode(body["answer"])
        finally:
            self.ctx.dns_exchange(query, reply, vantage="function", service="route53")
        return _decode(reply)


def _wire_name(dotted):
    """``dotted`` in uncompressed DNS label form."""
    return b"".join(bytes([len(p)]) + p.encode() for p in dotted.rstrip(".").split(".")) + b"\x00"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An HTTPS record in service mode is served with its priority, target and SvcParams encoded as
    written: alpn as length-prefixed protocol ids and port as a 16-bit value, keys ascending.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/ResourceRecordTypes.html
    """
    r53 = ctx.client("route53")
    lam, fn = _forwarder(ctx)
    apex = f"{ctx.unique_name('sim2real-r53hs-')}.example.test."
    made = r53.create_hosted_zone(Name=apex, CallerReference=ctx.unique_name("r53hs-"),
                                  HostedZoneConfig={"PrivateZone": False, "Comment": CHECK})
    zone_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _clear_zone(r53, z), "NoSuchHostedZone"))
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id.split("/")[-1],
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])
    servers = made["DelegationSet"]["NameServers"]
    assert servers, f"the new zone lists no name servers: {made['DelegationSet']!r}"
    name = f"www.{apex}"
    target = f"svc.{apex}"
    value = f'2 {target} port=8443 alpn="h2,h3"'

    _apply(r53, zone_id, [{"Action": "CREATE", "ResourceRecordSet": {
        "Name": name, "Type": "HTTPS", "TTL": 300, "ResourceRecords": [{"Value": value}]}}])
    stored = r53.list_resource_record_sets(HostedZoneId=zone_id, StartRecordName=name,
                                           StartRecordType="HTTPS")["ResourceRecordSets"]
    mine = [rr for rr in stored if rr["Name"] == name and rr["Type"] == "HTTPS"]
    assert len(mine) == 1 and len(mine[0]["ResourceRecords"]) == 1, (
        f"the zone must hold one HTTPS record with one value at {name}, holds {mine!r}")

    asker = _Asker(ctx, lam, fn)
    served = _wait_for(lambda: asker.ask(servers[0], name, _TYPE_HTTPS),
                       lambda r: r["rcode"] == 0 and r["answers"], f"an HTTPS answer for {name}", 120.0)
    alpn = b"".join(bytes([len(p)]) + p for p in (b"h2", b"h3"))
    want = (struct.pack(">H", 2) + _wire_name(target)
            + struct.pack(">HH", 1, len(alpn)) + alpn
            + struct.pack(">HHH", 3, 2, 8443))
    got = [(owner, rtype, rdata) for owner, rtype, rdata in served["answers"]]
    assert got == [(name, _TYPE_HTTPS, want)], (
        f"expected one HTTPS answer at {name} with RDATA {want.hex()}; "
        f"got {[(o, t, d.hex()) for o, t, d in got]!r}")
    again = asker.ask(servers[-1], name, _TYPE_HTTPS)
    assert [d for _o, _t, d in again["answers"]] == [want] and again["aa"], (
        f"another name server must serve the same RDATA authoritatively; AA={again['aa']} "
        f"got {[d.hex() for _o, _t, d in again['answers']]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
