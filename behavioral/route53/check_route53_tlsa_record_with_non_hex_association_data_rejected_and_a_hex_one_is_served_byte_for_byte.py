"""route53-tlsa-record-with-non-hex-association-data-rejected-and-a-hex-one-is-served-byte-for-byte."""
from __future__ import annotations

import base64
import io
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route53-tlsa-record-with-non-hex-association-data-rejected-and-a-hex-one-is-served-byte-for-byte"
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
_TYPE_TLSA = 52
_DIGEST = "8f43288ad272f3103b6fb1428485ea3014c0bcfe547e6d1d4c8a7e4c5e3b2d10"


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
    role = ctx.unique_name("sim2real-r53tl-role-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("relay.py", _FORWARDER)
    name = ctx.unique_name("sim2real-r53tl-fn-")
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


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the malformed change was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A TLSA record whose association data is not hexadecimal is refused with InvalidChangeBatch
    and publishes nothing, while the same record with hex data is served byte for byte.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/ResourceRecordTypes.html
    """
    r53 = ctx.client("route53")
    lam, fn = _forwarder(ctx)
    apex = f"{ctx.unique_name('sim2real-r53tl-')}.example.test."
    made = r53.create_hosted_zone(Name=apex, CallerReference=ctx.unique_name("r53tl-"),
                                  HostedZoneConfig={"PrivateZone": False, "Comment": CHECK})
    zone_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _clear_zone(r53, z), "NoSuchHostedZone"))
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id.split("/")[-1],
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])
    servers = made["DelegationSet"]["NameServers"]
    assert servers, f"the new zone lists no name servers: {made['DelegationSet']!r}"
    name = f"_443._tcp.www.{apex}"
    bad_data = "not-hex-data"
    bad_value = f"3 1 1 {bad_data}"

    def tlsa(value):
        return {"Action": "CREATE", "ResourceRecordSet": {
            "Name": name, "Type": "TLSA", "TTL": 60, "ResourceRecords": [{"Value": value}]}}

    code, message = _refusal(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": [tlsa(bad_value)]}))
    expected = (
        "[Invalid Resource Record: 'FATAL problem: TLSAInvalidValue (Invalid value for field "
        f"\"Certificate Association Data\") encountered with 'Invalid hex string found: {bad_data}'']"
    )
    assert (code, message) == ("InvalidChangeBatch", expected), (
        f"non-hex TLSA data answered {code!r}: {message!r}")
    listed = r53.list_resource_record_sets(HostedZoneId=zone_id, StartRecordName=name,
                                           StartRecordType="TLSA")["ResourceRecordSets"]
    assert [rr["Type"] for rr in listed if rr["Name"] == name] == [], (
        f"the refused change left records at the name: {listed!r}")
    # the name servers answer for the zone only once its creation is INSYNC
    _wait_for(lambda: r53.get_change(Id=made["ChangeInfo"]["Id"])["ChangeInfo"]["Status"],
              lambda s: s == "INSYNC", "the zone's creation INSYNC", 240.0)
    asker = _Asker(ctx, lam, fn)
    absent = asker.ask(servers[0], name, _TYPE_TLSA)
    assert (absent["rcode"], absent["aa"], absent["answers"]) == (3, True, []), (
        f"the refused name must be an authoritative NXDOMAIN; RCODE {absent['rcode']} "
        f"AA={absent['aa']} answers {absent['answers']!r}")

    _apply(r53, zone_id, [tlsa(f"3 1 1 {_DIGEST}")])
    served = _wait_for(lambda: asker.ask(servers[1], name, _TYPE_TLSA),
                       lambda r: r["rcode"] == 0 and r["answers"], f"a TLSA answer for {name}", 120.0)
    want = bytes([3, 1, 1]) + bytes.fromhex(_DIGEST)
    got = [(rtype, rdata) for _o, rtype, rdata in served["answers"]]
    assert got == [(_TYPE_TLSA, want)], (
        f"the TLSA answer must carry usage 3, selector 1, matching type 1 and the digest; "
        f"got {[(t, d.hex()) for t, d in got]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
