"""route53-txt-record-with-several-strings-is-answered-with-every-string-in-order."""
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

CHECK = "route53-txt-record-with-several-strings-is-answered-with-every-string-in-order"
GROUP = "resource-record-sets"
SERVICES = ["route53"]

# The relay only forwards bytes: it resolves the name server's host name, opens one TCP
# connection per query and returns the reply (or the failure) without judging either.
_RELAY_SRC = r'''
import base64
import socket


def _read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed after %d of %d bytes" % (len(buf), n))
        buf += chunk
    return buf


def handler(event, context):
    try:
        msg = base64.b64decode(event["query"])
        ip = socket.getaddrinfo(event["host"], 53, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        with socket.create_connection((ip, 53), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(len(msg).to_bytes(2, "big") + msg)
            size = int.from_bytes(_read_exact(sock, 2), "big")
            return {"reply": base64.b64encode(_read_exact(sock, size)).decode()}
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc)}
'''

_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_TAG = "route53-txt-strings"
_QTYPE = {"TXT": 16}
_QNAME = {v: k for k, v in _QTYPE.items()}


def _code(exc):
    return exc.response["Error"]["Code"]


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(ctx, probe, done, *, cap_s, what):
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out waiting for {what}; last observed {last!r}")
        time.sleep(2.0)


def _delete_role(iam, name):
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if _code(exc) != "NoSuchEntity":
            raise


def _delete_function(lam, name):
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if _code(exc) != "ResourceNotFoundException":
            raise


def _deploy_relay(ctx):
    """A Lambda function outside any VPC that relays one DNS query over TCP. Returns its name."""
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    role = ctx.unique_name("sim2real-txtstr-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _RELAY_SRC)
    fn = ctx.unique_name("sim2real-txtstr-fn-")
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, Timeout=30, MemorySize=128,
                Tags={"sim2real": _TAG},
            )
            break
        except ClientError as exc:
            # A role created moments ago is not yet assumable by Lambda.
            if (_code(exc) != "InvalidParameterValueException"
                    or "cannot be assumed" not in exc.response["Error"]["Message"]
                    or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda: _delete_function(lam, fn))
    cfg = _poll(ctx, lambda: lam.get_function_configuration(FunctionName=fn),
                lambda c: c["State"] != "Pending", cap_s=120, what="the relay to leave Pending")
    assert cfg["State"] == "Active", f"relay function state is {cfg['State']!r}: {cfg!r}"
    return fn


def _build_query(name, rtype):
    qid = secrets.randbits(15) + 1
    qname = b"".join(bytes([len(p)]) + p.encode("ascii")
                     for p in name.rstrip(".").split(".")) + b"\x00"
    return qid, struct.pack(">HHHHHH", qid, 0, 1, 0, 0, 0) + qname + struct.pack(
        ">HH", _QTYPE[rtype], 1)


def _name_at(buf, off):
    labels, end, hops = [], None, 0
    while True:
        n = buf[off]
        if n & 0xC0 == 0xC0:
            end = off + 2 if end is None else end
            off = ((n & 0x3F) << 8) | buf[off + 1]
            hops += 1
            assert hops < 32, "compression pointer loop in the reply"
        elif n == 0:
            return ".".join(labels) + ".", (off + 1 if end is None else end)
        else:
            labels.append(buf[off + 1:off + 1 + n].decode("latin-1"))
            off += 1 + n


def _records(buf, off, count):
    out = []
    for _ in range(count):
        name, off = _name_at(buf, off)
        rtype, _cls, ttl, size = struct.unpack(">HHIH", buf[off:off + 10])
        off += 10
        kind = _QNAME.get(rtype, rtype)
        if kind == "TXT":
            parts, p = [], off
            while p < off + size:
                parts.append(buf[p + 1:p + 1 + buf[p]].decode("latin-1"))
                p += 1 + buf[p]
            data = tuple(parts)
        else:
            data = buf[off:off + size].hex()
        out.append({"name": name, "type": kind, "ttl": ttl, "data": data})
        off += size
    return out, off


def _parse(raw, qid):
    rid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", raw[:12])
    assert rid == qid and flags & 0x8000, f"reply is not the answer to query {qid}: {raw.hex()}"
    off = 12
    for _ in range(qd):
        _n, off = _name_at(raw, off)
        off += 4
    answers, off = _records(raw, off, an)
    authority, _off = _records(raw, off, ns)
    return {"rcode": flags & 0xF, "aa": bool(flags & 0x400), "answers": answers,
            "authority": authority}


def _ask(ctx, fn, ns_host, name, rtype):
    """Send one query through the relay, log it and return the parsed reply."""
    qid, query = _build_query(name, rtype)
    reply = None
    try:
        res = json.loads(ctx.client("lambda").invoke(
            FunctionName=fn, Payload=json.dumps(
                {"host": ns_host, "query": base64.b64encode(query).decode()}).encode(),
        )["Payload"].read())
        assert "reply" in res, f"the relay could not complete the {rtype} query: {res!r}"
        reply = base64.b64decode(res["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="route53")
    return _parse(reply, qid)


def _change(ctx, r53, zone_id, changes):
    """Submit a change batch and wait for INSYNC."""
    for attempt in range(5):
        try:
            cid = r53.change_resource_record_sets(
                HostedZoneId=zone_id, ChangeBatch={"Changes": changes})["ChangeInfo"]["Id"]
            break
        except ClientError as exc:
            if _code(exc) != "PriorRequestNotComplete" or attempt == 4:
                raise
            time.sleep(2 * (attempt + 1))
    status = _poll(ctx, lambda: r53.get_change(Id=cid)["ChangeInfo"]["Status"],
                   lambda s: s == "INSYNC", cap_s=180, what=f"change {cid} to be INSYNC")
    assert status == "INSYNC", status


def _drop_zone(ctx, r53, zone_id):
    try:
        rrsets, kwargs = [], {"HostedZoneId": zone_id}
        while True:
            page = r53.list_resource_record_sets(**kwargs)
            rrsets += [r for r in page["ResourceRecordSets"] if r["Type"] not in ("NS", "SOA")]
            if not page["IsTruncated"]:
                break
            kwargs.update(StartRecordName=page["NextRecordName"],
                          StartRecordType=page["NextRecordType"])
        if rrsets:
            r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
                {"Action": "DELETE", "ResourceRecordSet": r} for r in rrsets]})
        r53.delete_hosted_zone(Id=zone_id)
    except ClientError as exc:
        if _code(exc) != "NoSuchHostedZone":
            raise


_LONG = "x" * 255
_MULTI = [("zulu", "alpha", "mike"), (_LONG, "tail")]
_SOLO = ("solo",)


def _quoted(strings):
    return " ".join(f'"{s}"' for s in strings)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A TXT record holding several character-strings is answered with every string, in the
    written order and unmerged, each record keeping its own group; a single-string record stays one.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/ResourceRecordTypes.html#TXTFormat
    """
    r53 = ctx.client("route53")
    fn = _deploy_relay(ctx)

    zone_name = f"{ctx.unique_name('sim2real-txtstr-').lower()}.example.test."
    created = r53.create_hosted_zone(Name=zone_name, CallerReference=ctx.unique_name("cr-"))
    zone_id = created["HostedZone"]["Id"]
    ctx.on_cleanup(lambda: _drop_zone(ctx, r53, zone_id))
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id.split("/")[-1],
                                 AddTags=[{"Key": "sim2real", "Value": _TAG}])
    ns_host = sorted(created["DelegationSet"]["NameServers"])[0]

    multi_name, solo_name = f"multi.{zone_name}", f"solo.{zone_name}"
    _change(ctx, r53, zone_id, [
        {"Action": "UPSERT", "ResourceRecordSet": {
            "Name": multi_name, "Type": "TXT", "TTL": 61,
            "ResourceRecords": [{"Value": _quoted(v)} for v in _MULTI]}},
        {"Action": "UPSERT", "ResourceRecordSet": {
            "Name": solo_name, "Type": "TXT", "TTL": 61,
            "ResourceRecords": [{"Value": _quoted(_SOLO)}]}},
    ])

    solo = _poll(ctx, lambda: _ask(ctx, fn, ns_host, solo_name, "TXT"),
                 lambda r: r["answers"], cap_s=60, what=f"{solo_name} to be served as TXT")
    assert [a["data"] for a in solo["answers"]] == [_SOLO], (
        f"a single-string TXT record must be served as one string: {solo!r}")

    multi = _poll(ctx, lambda: _ask(ctx, fn, ns_host, multi_name, "TXT"),
                  lambda r: r["answers"], cap_s=60, what=f"{multi_name} to be served as TXT")
    assert multi["rcode"] == 0 and multi["aa"] is True, (
        f"the zone's name server must answer authoritatively with NOERROR: {multi!r}")
    assert {(a["type"], a["ttl"]) for a in multi["answers"]} == {("TXT", 61)}, (
        f"every answer must be a TXT record with the configured TTL: {multi['answers']!r}")
    got = sorted(a["data"] for a in multi["answers"])
    assert got == sorted(_MULTI), (
        f"each written value must be served as its own record with its strings in written order: "
        f"got {got!r}, wanted {sorted(_MULTI)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
