"""route53-caa-query-for-a-name-without-a-caa-record-rejected-with-nodata-beside-a-served-caa-set."""
from __future__ import annotations

import base64
import io
import json
import secrets
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route53-caa-query-for-a-name-without-a-caa-record-rejected-with-nodata-beside-a-served-caa-set"
GROUP = "resource-record-sets"
SERVICES = ["route53"]

# The function only moves bytes: it connects to the name server over TCP, sends one framed
# message and hands back the reply or the failure text.
_RELAY_SRC = r'''
import base64
import socket
import struct


def _take(conn, want):
    got = bytearray()
    while len(got) < want:
        piece = conn.recv(want - len(got))
        if not piece:
            raise ConnectionError("peer closed after %d of %d bytes" % (len(got), want))
        got.extend(piece)
    return bytes(got)


def handler(event, context):
    try:
        packet = base64.b64decode(event["packet"])
        addr = socket.getaddrinfo(event["server"], 53, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        with socket.create_connection((addr, 53), timeout=5) as conn:
            conn.settimeout(5)
            conn.sendall(struct.pack(">H", len(packet)) + packet)
            (size,) = struct.unpack(">H", _take(conn, 2))
            return {"reply": base64.b64encode(_take(conn, size)).decode()}
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc)}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_TAG = "route53-caa-query"
_A, _SOA, _CAA = 1, 6, 257
_CAA_SET = {(0, "issue", "ca.example.net"), (0, "issuewild", ";"),
            (128, "iodef", "mailto:security@example.com")}
_TTL = 120
_CONVERGE_WAIT_S = 120


def _code(exc):
    return exc.response["Error"]["Code"]


def _within(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _until(ctx, probe, accept, *, cap_s, what):
    """Call probe until accept(result) holds, at most cap_s (shortened to the time left)."""
    stop = time.monotonic() + _within(ctx, cap_s)
    while True:
        seen = probe()
        if accept(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"gave up waiting for {what}; last seen {seen!r}")
        time.sleep(2.0)


def _tolerate(fn, *absent_codes):
    try:
        fn()
    except ClientError as exc:
        if _code(exc) not in absent_codes:
            raise


def _start_relay(ctx):
    """Create the relay function (no VPC, role with only a trust policy) and return its name."""
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    role_name = ctx.unique_name("sim2real-caaq-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _tolerate(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _RELAY_SRC)
    fn = ctx.unique_name("sim2real-caaq-fn-")
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": archive.getvalue()}, Timeout=30, MemorySize=128,
                Tags={"sim2real": _TAG})
            break
        except ClientError as exc:
            # IAM has not yet made the new role assumable.
            if (_code(exc) != "InvalidParameterValueException" or attempt == 9
                    or "cannot be assumed" not in exc.response["Error"]["Message"]):
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda: _tolerate(
        lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    state = _until(ctx, lambda: lam.get_function_configuration(FunctionName=fn)["State"],
                   lambda s: s != "Pending", cap_s=120, what="the relay function to leave Pending")
    assert state == "Active", f"relay function state is {state!r}"
    return fn


def _encode_query(name, qtype):
    """A recursion-off question for name and qtype."""
    qid = secrets.randbits(15) + 1
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split("."))
    return qid, struct.pack(">HHHHHH", qid, 0, 1, 0, 0, 0) + labels + b"\x00" + struct.pack(
        ">HH", qtype, 1)


def _read_name(buf, pos):
    labels, resume, jumps = [], None, 0
    while True:
        size = buf[pos]
        if size & 0xC0 == 0xC0:
            resume = pos + 2 if resume is None else resume
            pos = ((size & 0x3F) << 8) | buf[pos + 1]
            jumps += 1
            assert jumps < 32, "name compression loops"
        elif size == 0:
            return ".".join(labels) + ".", (pos + 1 if resume is None else resume)
        else:
            labels.append(buf[pos + 1:pos + 1 + size].decode("latin-1"))
            pos += 1 + size


def _decode_reply(buf, qid):
    ident, flags, nq, *counts = struct.unpack(">HHHHHH", buf[:12])
    assert ident == qid and flags & 0x8000, f"not the reply to query {qid}: {buf.hex()}"
    pos = 12
    for _ in range(nq):
        _, pos = _read_name(buf, pos)
        pos += 4
    sections = []
    for count in counts[:2]:
        rrs = []
        for _ in range(count):
            owner, pos = _read_name(buf, pos)
            rtype, _cls, ttl, size = struct.unpack(">HHIH", buf[pos:pos + 10])
            pos += 10
            rdata = buf[pos:pos + size]
            pos += size
            if rtype == _CAA:
                tag_len = rdata[1]
                value = (rdata[0], rdata[2:2 + tag_len].decode("ascii"),
                         rdata[2 + tag_len:].decode("ascii"))
            elif rtype == _A:
                value = ".".join(str(b) for b in rdata)
            else:
                value = rdata.hex()
            rrs.append({"name": owner, "type": rtype, "ttl": ttl, "value": value})
        sections.append(rrs)
    return {"rcode": flags & 0xF, "aa": bool(flags & 0x400),
            "answer": sections[0], "authority": sections[1]}


def _ask(ctx, fn, server, name, qtype):
    qid, packet = _encode_query(name, qtype)
    reply = None
    try:
        out = json.loads(ctx.client("lambda").invoke(FunctionName=fn, Payload=json.dumps(
            {"server": server, "packet": base64.b64encode(packet).decode()}).encode()
        )["Payload"].read())
        assert "reply" in out, f"the relay could not complete the query: {out!r}"
        reply = base64.b64decode(out["reply"])
    finally:
        ctx.dns_exchange(packet, reply, vantage="function", service="route53")
    return _decode_reply(reply, qid)


def _publish(ctx, r53, zone_id, changes):
    """Apply a change batch and wait until it is INSYNC."""
    for attempt in range(5):
        try:
            change_id = r53.change_resource_record_sets(
                HostedZoneId=zone_id, ChangeBatch={"Changes": changes})["ChangeInfo"]["Id"]
            break
        except ClientError as exc:
            if _code(exc) != "PriorRequestNotComplete" or attempt == 4:
                raise
            time.sleep(2 * (attempt + 1))
    status = _until(ctx, lambda: r53.get_change(Id=change_id)["ChangeInfo"]["Status"],
                    lambda s: s == "INSYNC", cap_s=180, what=f"change {change_id} to be INSYNC")
    assert status == "INSYNC", status


def _remove_zone(r53, zone_id):
    def go():
        leftovers, kwargs = [], {"HostedZoneId": zone_id}
        while True:
            page = r53.list_resource_record_sets(**kwargs)
            leftovers += [r for r in page["ResourceRecordSets"] if r["Type"] not in ("NS", "SOA")]
            if not page["IsTruncated"]:
                break
            kwargs.update(StartRecordName=page["NextRecordName"],
                          StartRecordType=page["NextRecordType"])
            if page.get("NextRecordIdentifier"):
                kwargs["StartRecordIdentifier"] = page["NextRecordIdentifier"]
        if leftovers:
            r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
                {"Action": "DELETE", "ResourceRecordSet": r} for r in leftovers]})
        r53.delete_hosted_zone(Id=zone_id)

    _tolerate(go, "NoSuchHostedZone")


def _quote_caa(flags, tag, value):
    return f'{flags} {tag} "{value}"'


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A CAA query is answered with each record's flags, tag and value, while the same query for
    a name that exists with only an A record gets NODATA: NOERROR, no answer and the zone's SOA.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/ResourceRecordTypes.html#CAAFormat
    """
    r53 = ctx.client("route53")
    fn = _start_relay(ctx)

    zone_name = f"{ctx.unique_name('sim2real-caaq-').lower()}.example.test."
    made = r53.create_hosted_zone(Name=zone_name, CallerReference=ctx.unique_name("cr-"))
    zone_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(lambda: _remove_zone(r53, zone_id))
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id.split("/")[-1],
                                 AddTags=[{"Key": "sim2real", "Value": _TAG}])
    server = sorted(made["DelegationSet"]["NameServers"])[0]

    with_caa, without_caa = f"issuer.{zone_name}", f"plain.{zone_name}"
    _publish(ctx, r53, zone_id, [
        {"Action": "UPSERT", "ResourceRecordSet": {
            "Name": with_caa, "Type": "CAA", "TTL": _TTL,
            "ResourceRecords": [{"Value": _quote_caa(*c)} for c in sorted(_CAA_SET)]}},
        {"Action": "UPSERT", "ResourceRecordSet": {
            "Name": without_caa, "Type": "A", "TTL": _TTL,
            "ResourceRecords": [{"Value": "203.0.113.90"}]}},
    ])

    served = _until(ctx, lambda: _ask(ctx, fn, server, with_caa, _CAA),
                    lambda r: r["answer"], cap_s=_CONVERGE_WAIT_S,
                    what=f"{with_caa} to be served as CAA")
    exists = _until(ctx, lambda: _ask(ctx, fn, server, without_caa, _A),
                    lambda r: r["answer"], cap_s=_CONVERGE_WAIT_S,
                    what=f"{without_caa} to be served as A")
    absent = _ask(ctx, fn, server, without_caa, _CAA)

    assert served["rcode"] == 0 and served["aa"] is True, (
        f"the CAA answer must be authoritative NOERROR: {served!r}")
    assert {(r["type"], r["ttl"]) for r in served["answer"]} == {(_CAA, _TTL)}, (
        f"every answer must be a CAA record with the configured TTL: {served['answer']!r}")
    assert {r["value"] for r in served["answer"]} == _CAA_SET and len(served["answer"]) == 3, (
        f"each CAA record must carry its flags, tag and value as written: {served['answer']!r}")

    assert [r["value"] for r in exists["answer"]] == ["203.0.113.90"], (
        f"positive control: the A query at the same name must be answered: {exists!r}")
    assert absent["rcode"] == 0 and absent["aa"] is True and absent["answer"] == [], (
        f"a CAA query at a name holding only an A record must be authoritative NODATA: "
        f"{absent!r}")
    assert [r["type"] for r in absent["authority"]] == [_SOA], (
        f"the NODATA answer must carry the zone's SOA in its authority section: "
        f"{absent['authority']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
