"""route53-record-ttl-chosen-is-served-by-the-name-server-and-alias-answers-carry-the-targets."""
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

CHECK = "route53-record-ttl-chosen-is-served-by-the-name-server-and-alias-answers-carry-the-targets"
GROUP = "resource-record-sets"
SERVICES = ["route53"]

# ===== helpers (self-contained) =====
# The check process may have no egress on port 53, so the queries are sent from a function with no
# VpcConfig. The function only relays bytes (resolve the server name, send over TCP, return the
# reply); the query is encoded and the reply decoded here, so the assertions grade the DNS message.

_RELAY_SRC = r'''
import base64
import socket

_TIMEOUT_S = 5


def _exchange(server, query_b64):
    msg = base64.b64decode(query_b64)
    try:
        ip = socket.getaddrinfo(server, 53, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        with socket.create_connection((ip, 53), timeout=_TIMEOUT_S) as sock:
            sock.settimeout(_TIMEOUT_S)
            sock.sendall(len(msg).to_bytes(2, "big") + msg)
            head = b""
            while len(head) < 2:
                chunk = sock.recv(2 - len(head))
                if not chunk:
                    return {"ok": False, "error": "closed before the length prefix"}
                head += chunk
            want, body = int.from_bytes(head, "big"), b""
            while len(body) < want:
                chunk = sock.recv(want - len(body))
                if not chunk:
                    return {"ok": False, "error": "closed mid-message"}
                body += chunk
        return {"ok": True, "reply": base64.b64encode(body).decode()}
    except Exception as exc:
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}


def handler(event, context):
    return _exchange(event["server"], event["query"])
'''

_TAGS = [{"Key": "sim2real", "Value": "route53-dns-answers"}]
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _code(exc):
    return exc.response.get("Error", {}).get("Code", "")


def _poll(probe, done, *, timeout_s, interval_s=2.0, what):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out after {timeout_s}s waiting for {what}; last={last!r}")
        time.sleep(interval_s)


# ---- the sending vantage ----------------------------------------------------------------------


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


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
    """Delete the group until several consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if _code(exc) != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _deploy_relay(ctx):
    """A VPC-less function running the relay, with a role that only trusts the function service."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role_name = ctx.unique_name("sim2real-r53dns-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST), Tags=_TAGS,
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role_name))
    fn = ctx.unique_name("sim2real-r53dns-fn-")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _RELAY_SRC)
    # Registered first so it runs after the function is deleted.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    deadline = time.monotonic() + 180
    while True:
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, MemorySize=128, Timeout=30, Tags={"sim2real": "route53-dns-answers"},
            )
            break
        except ClientError as exc:
            # The role was created moments ago and may not be assumable yet.
            if _code(exc) != "InvalidParameterValueException" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    ctx.on_cleanup(lambda: _delete_function(lam, fn))
    cfg = _poll(lambda: lam.get_function_configuration(FunctionName=fn),
                lambda c: c.get("State") in ("Active", "Failed"),
                timeout_s=300, interval_s=2, what=f"function {fn} to leave Pending")
    assert cfg["State"] == "Active", f"relay function state {cfg['State']!r}: {cfg.get('StateReason')!r}"
    return lam, fn


# ---- DNS codec --------------------------------------------------------------------------------

_QTYPE = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "TXT": 16}
_QNAME = {v: k for k, v in _QTYPE.items()}


def _build_query(name, rtype):
    """An RD-off query for one name. Returns (id, message)."""
    qid = secrets.randbits(15) + 1
    labels = [p for p in name.rstrip(".").split(".") if p]
    wire = b"".join(bytes([len(p)]) + p.encode("ascii") for p in labels) + b"\x00"
    return qid, struct.pack(">HHHHHH", qid, 0, 1, 0, 0, 0) + wire + struct.pack(">HH", _QTYPE[rtype], 1)


def _name_at(buf, off):
    """A domain name at ``off`` (compression followed). Returns (name with trailing dot, next offset)."""
    labels, resume, hops = [], None, 0
    while True:
        n = buf[off]
        if n & 0xC0 == 0xC0:
            resume = off + 2 if resume is None else resume
            off = ((n & 0x3F) << 8) | buf[off + 1]
            hops += 1
            assert hops < 32, "compression pointer loop in a DNS reply"
        elif n == 0:
            return ".".join(labels) + ".", (off + 1 if resume is None else resume)
        else:
            labels.append(buf[off + 1:off + 1 + n].decode("latin-1"))
            off += 1 + n


def _records(buf, off, count):
    out = []
    for _ in range(count):
        name, off = _name_at(buf, off)
        rt, _cls, ttl, rdlen = struct.unpack(">HHIH", buf[off:off + 10])
        off += 10
        kind = _QNAME.get(rt, str(rt))
        if kind == "A":
            data = ".".join(str(b) for b in buf[off:off + rdlen])
        elif kind in ("CNAME", "NS"):
            data = _name_at(buf, off)[0]
        else:
            data = buf[off:off + rdlen].hex()
        out.append({"name": name, "type": kind, "ttl": ttl, "data": data})
        off += rdlen
    return out, off


def _parse_reply(raw, qid):
    rid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", raw[:12])
    assert rid == qid, f"reply id {rid} is not the query id {qid}"
    assert flags & 0x8000, f"reply without the response bit: flags=0x{flags:04x}"
    off = 12
    for _ in range(qd):
        off = _name_at(raw, off)[1] + 4
    answers, off = _records(raw, off, an)
    authority, off = _records(raw, off, ns)
    return {"rcode": flags & 0xF, "aa": bool(flags & 0x0400), "answers": answers,
            "authority": authority}


def _ask(ctx, lam, fn, server, name, rtype):
    """One query to the zone's own name server, logged whether or not it was answered."""
    qid, query = _build_query(name, rtype)
    reply = None
    try:
        resp = lam.invoke(FunctionName=fn, InvocationType="RequestResponse",
                          Payload=json.dumps({"server": server,
                                              "query": base64.b64encode(query).decode()}).encode())
        body = json.loads(resp["Payload"].read())
        assert resp["StatusCode"] == 200 and not resp.get("FunctionError"), (
            f"relay failed to run: {resp.get('FunctionError')!r} {body!r}")
        assert body.get("ok"), f"query {rtype} {name} to {server} not completed: {body!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="route53")
    return _parse_reply(reply, qid)


def _same(a, b):
    return a.rstrip(".").lower() == b.rstrip(".").lower()


def _answer_of(ctx, lam, fn, server, name, ok, what):
    """Ask for the A answer to ``name`` until ``ok(reply)``; returns that reply."""
    return _poll(lambda: _ask(ctx, lam, fn, server, name, "A"), ok,
                 timeout_s=90.0, interval_s=2.0, what=what)


# ---- hosted zone ------------------------------------------------------------------------------


def _list_all(r53, zone_id):
    out, kwargs = [], {"HostedZoneId": zone_id}
    while True:
        page = r53.list_resource_record_sets(**kwargs)
        out.extend(page["ResourceRecordSets"])
        if not page.get("IsTruncated"):
            return out
        kwargs["StartRecordName"] = page["NextRecordName"]
        kwargs["StartRecordType"] = page["NextRecordType"]
        if page.get("NextRecordIdentifier"):
            kwargs["StartRecordIdentifier"] = page["NextRecordIdentifier"]


def _apply(r53, zone_id, changes):
    """Submit a batch and wait for INSYNC."""
    change_id = r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": changes})["ChangeInfo"]["Id"]
    _poll(lambda: r53.get_change(Id=change_id)["ChangeInfo"]["Status"], lambda s: s == "INSYNC",
          timeout_s=180.0, interval_s=2.0, what=f"change {change_id} to be INSYNC")


def _drop_zone(r53, zone_id):
    """Delete every non-apex record (aliases first), then the zone."""
    try:
        left = [r for r in _list_all(r53, zone_id) if r["Type"] not in ("NS", "SOA")]
        for group in ([r for r in left if "AliasTarget" in r], [r for r in left if "AliasTarget" not in r]):
            if group:
                r53.change_resource_record_sets(
                    HostedZoneId=zone_id,
                    ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": r} for r in group]})
        r53.delete_hosted_zone(Id=zone_id)
    except ClientError as exc:
        if _code(exc) != "NoSuchHostedZone":
            raise


def _make_zone(ctx, r53):
    """A public zone and its first name server host; teardown registered at creation."""
    label = ctx.unique_name("sim2real-r53dns").lower().replace("_", "-")
    made = r53.create_hosted_zone(
        Name=f"{label}.example.test.", CallerReference=f"cr-{secrets.token_hex(12)}",
        HostedZoneConfig={"Comment": "sim2real dns answers", "PrivateZone": False})
    zone_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(lambda: _drop_zone(r53, zone_id))
    return zone_id, made["HostedZone"]["Name"], made["DelegationSet"]["NameServers"][0]


def _a_record(name, ttl, values):
    return {"Name": name, "Type": "A", "TTL": ttl, "ResourceRecords": [{"Value": v} for v in values]}


# ===== end helpers =====

_PLAIN_TTL, _PLAIN_NEW_TTL = 77, 400
_TARGET_TTL, _TARGET_NEW_TTL = 123, 321
_PLAIN_IP, _TARGET_IP = "192.0.2.30", "192.0.2.31"


def _serves(ip, ttl, name):
    def ok(reply):
        recs = [r for r in reply["answers"] if r["type"] == "A"]
        return (reply["rcode"] == 0 and bool(recs) and _same(recs[0]["name"], name)
                and all(r["data"] == ip and r["ttl"] == ttl for r in recs))
    return ok


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """The name server answers an A query with exactly the TTL chosen on the record set, and an
    alias to a record set in the same zone is answered with the target's address and TTL.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resource-record-sets-values-basic.html#rrsets-values-basic-ttl
    """
    r53 = ctx.client("route53")
    lam, fn = _deploy_relay(ctx)
    zone_id, zone, server = _make_zone(ctx, r53)
    bare_zone_id = zone_id.rsplit("/", 1)[-1]

    plain, target, alias = f"plain.{zone}", f"target.{zone}", f"alias.{zone}"
    _apply(r53, zone_id, [
        {"Action": "CREATE", "ResourceRecordSet": _a_record(plain, _PLAIN_TTL, [_PLAIN_IP])},
        {"Action": "CREATE", "ResourceRecordSet": _a_record(target, _TARGET_TTL, [_TARGET_IP])},
        {"Action": "CREATE", "ResourceRecordSet": {
            "Name": alias, "Type": "A",
            "AliasTarget": {"HostedZoneId": bare_zone_id, "DNSName": target,
                            "EvaluateTargetHealth": False}}},
    ])

    # Asked twice: an authoritative answer is not a cached one, so the TTL does not count down.
    for _ in range(2):
        reply = _answer_of(ctx, lam, fn, server, plain, _serves(_PLAIN_IP, _PLAIN_TTL, plain),
                           f"{plain} to be served with TTL {_PLAIN_TTL}")
        assert reply["aa"], f"the answer for {plain} is not authoritative: {reply!r}"
    reply = _answer_of(ctx, lam, fn, server, target, _serves(_TARGET_IP, _TARGET_TTL, target),
                       f"{target} to be served with TTL {_TARGET_TTL}")
    assert reply["aa"], f"the answer for {target} is not authoritative: {reply!r}"

    reply = _answer_of(ctx, lam, fn, server, alias, _serves(_TARGET_IP, _TARGET_TTL, alias),
                       f"{alias} to answer with the target's address and TTL {_TARGET_TTL}")
    assert [r["type"] for r in reply["answers"]] == ["A"], (
        f"the alias answer holds {reply['answers']!r}; expected one A record and no CNAME")

    # Rewriting the TTLs is reflected in what the name server serves; the alias follows its target.
    _apply(r53, zone_id, [
        {"Action": "UPSERT", "ResourceRecordSet": _a_record(plain, _PLAIN_NEW_TTL, [_PLAIN_IP])},
        {"Action": "UPSERT", "ResourceRecordSet": _a_record(target, _TARGET_NEW_TTL, [_TARGET_IP])},
    ])
    _answer_of(ctx, lam, fn, server, plain, _serves(_PLAIN_IP, _PLAIN_NEW_TTL, plain),
               f"{plain} to be served with TTL {_PLAIN_NEW_TTL}")
    reply = _answer_of(ctx, lam, fn, server, alias, _serves(_TARGET_IP, _TARGET_NEW_TTL, alias),
                       f"{alias} to follow the target's TTL {_TARGET_NEW_TTL}")
    assert {r["ttl"] for r in reply["answers"]} == {_TARGET_NEW_TTL}, (
        f"alias TTLs after the target's rewrite were {reply['answers']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
