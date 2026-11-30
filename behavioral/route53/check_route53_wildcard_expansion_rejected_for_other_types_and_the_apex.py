"""route53-wildcard-expansion-rejected-for-other-types-and-the-apex."""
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

CHECK = "route53-wildcard-expansion-rejected-for-other-types-and-the-apex"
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

_WILD_TTL = 300
_FIRST = ["192.0.2.10", "192.0.2.11"]
_REPLACED = ["192.0.2.12"]
_EXPLICIT = "192.0.2.20"


def _is_answer(values, name):
    def ok(reply):
        return (reply["rcode"] == 0 and len(reply["answers"]) > 0
                and sorted(r["data"] for r in reply["answers"] if r["type"] == "A") == sorted(values)
                and _same(reply["answers"][0]["name"], name))
    return ok


def _assert_no_data(reply, what):
    assert reply["rcode"] == 0 and reply["aa"] and reply["answers"] == [], (
        f"{what}: expected an authoritative NOERROR with no answer, got {reply!r}")
    assert [r["type"] for r in reply["authority"]] == ["SOA"], (
        f"{what}: expected the zone's SOA alone in the authority section, got {reply['authority']!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:native",
      "plane:data")
def run(ctx) -> None:
    """A wildcard record set expands for an A query of a name no record names, with the wildcard's
    values and TTL under the queried name, and does not expand for another record type or for the
    zone apex; a record at the exact name wins.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/DomainNameFormat.html#domain-name-format-asterisk
    """
    r53 = ctx.client("route53")
    lam, fn = _deploy_relay(ctx)
    zone_id, zone, server = _make_zone(ctx, r53)

    fixed = f"fixed.{zone}"
    _apply(r53, zone_id, [
        {"Action": "CREATE", "ResourceRecordSet": _a_record(f"*.{zone}", _WILD_TTL, _FIRST)},
        {"Action": "CREATE", "ResourceRecordSet": _a_record(fixed, _WILD_TTL, [_EXPLICIT])},
    ])

    # The positive control: two names no record set names, each answered under the queried name.
    unrecorded = []
    for _ in range(2):
        asked = f"nx-{secrets.token_hex(4)}.{zone}"
        unrecorded.append(asked)
        reply = _answer_of(ctx, lam, fn, server, asked, _is_answer(_FIRST, asked),
                           f"{asked} to answer with the wildcard values")
        assert reply["aa"], f"the answer for {asked} is not authoritative: {reply!r}"
        owners = {r["name"] for r in reply["answers"]}
        assert len(owners) == 1 and _same(owners.pop(), asked), (
            f"answer owner names for {asked} were {reply['answers']!r}, not the queried name")
        ttls = {r["ttl"] for r in reply["answers"]}
        assert ttls == {_WILD_TTL}, f"wildcard answer TTLs for {asked} were {ttls!r}, expected {_WILD_TTL}"

    # The record set at the exact name wins over the wildcard that would also match it.
    reply = _answer_of(ctx, lam, fn, server, fixed, _is_answer([_EXPLICIT], fixed),
                       f"{fixed} to answer with its own value")
    assert [r["data"] for r in reply["answers"]] == [_EXPLICIT], (
        f"the exact-name record set did not take precedence: {reply['answers']!r}")

    # A name with several labels below the zone is expanded the same way, also below an existing name.
    deeper = f"deeper.{fixed}"
    reply = _answer_of(ctx, lam, fn, server, deeper, _is_answer(_FIRST, deeper),
                       f"{deeper} to answer with the wildcard values")
    assert reply["aa"] and {r["ttl"] for r in reply["answers"]} == {_WILD_TTL}, (
        f"the multi-label name {deeper} was answered {reply!r}")

    # The wildcard holds A data only: the same unrecorded name has nothing of another type.
    _assert_no_data(_ask(ctx, lam, fn, server, unrecorded[0], "TXT"),
                    f"a TXT query for {unrecorded[0]}")
    # The wildcard stands for the labels below the zone, not for the zone's own name.
    _assert_no_data(_ask(ctx, lam, fn, server, zone, "A"), f"an A query for the apex {zone}")
    # Changing the wildcard changes what an unrecorded name resolves to, with no other write.
    _apply(r53, zone_id, [{"Action": "UPSERT",
                           "ResourceRecordSet": _a_record(f"*.{zone}", _WILD_TTL, _REPLACED)}])
    reply = _answer_of(ctx, lam, fn, server, unrecorded[1], _is_answer(_REPLACED, unrecorded[1]),
                       f"{unrecorded[1]} to answer with the replaced wildcard value")
    assert [r["data"] for r in reply["answers"]] == _REPLACED, (
        f"the replaced wildcard answered {reply['answers']!r} for {unrecorded[1]}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
