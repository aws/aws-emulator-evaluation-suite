"""route53-delegated-domain-a-record-resolves-through-public-dns-and-unpublished-sibling-is-nxdomain."""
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

CHECK = "route53-delegated-domain-a-record-resolves-through-public-dns-and-unpublished-sibling-is-nxdomain"
GROUP = "public-dns-resolution"
SERVICES = ["route53"]

_BASELINE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_SCENARIO = "r53-public-dns-resolution"
_VALUES = ["192.0.2.10", "192.0.2.11"]
_TTL = 60

_RELAY_SRC = r'''
import base64
import socket


def _nameserver():
    with open("/etc/resolv.conf") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                return parts[1]
    return None


def _read(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed after %d of %d bytes" % (len(buf), n))
        buf += chunk
    return buf


def handler(event, context):
    try:
        server = _nameserver()
        if server is None:
            return {"ok": False, "error": "no nameserver in resolv.conf"}
        msg = base64.b64decode(event["query"])
        sock = socket.create_connection((server, 53), timeout=5)
        try:
            sock.settimeout(5)
            sock.sendall(len(msg).to_bytes(2, "big") + msg)
            size = int.from_bytes(_read(sock, 2), "big")
            reply = _read(sock, size)
        finally:
            sock.close()
        return {"ok": True, "reply": base64.b64encode(reply).decode()}
    except Exception as exc:
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_record(r53, zone_id, rrset) -> None:
    """Delete the record set; a record that is already gone is the only tolerated answer."""
    try:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": rrset}]},
        )
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "InvalidChangeBatch" and "but it was not found" in err["Message"]:
            return
        raise


def _baseline_zone(r53):
    """(zone id, apex name with the trailing dot) of the public zone carrying the baseline tag."""
    for page in r53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            found = r53.list_tags_for_resource(
                ResourceType="hostedzone", ResourceId=zone_id)["ResourceTagSet"]["Tags"]
            if _BASELINE_TAG in found:
                return zone_id, zone["Name"]
    raise AssertionError(
        "no public hosted zone carries the DNS baseline tag, so the account has no delegated domain"
    )


def _zip(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", src)
    return buf.getvalue()


def _vantage(ctx):
    """A function outside any VPC whose role holds only a trust policy; returns its name."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    tagged = {"sim2real": _SCENARIO}

    role = ctx.unique_name("sim2real-r53dns-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Description="sim2real relay role", Tags=[{"Key": "sim2real", "Value": _SCENARIO}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-r53dns-fn-")
    # A new role is not assumable at once and no read reports when it is, so the first use retries.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(_RELAY_SRC)}, Timeout=30, MemorySize=128, Tags=tagged,
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err["Message"] or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn


def _query(name: str) -> tuple[int, bytes]:
    """An A query for ``name`` with recursion desired: (transaction id, message)."""
    qid = secrets.randbits(16)
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in name.rstrip(".").split(".")
    ) + b"\x00"
    return qid, struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)


def _name_at(msg: bytes, off: int) -> tuple[str, int]:
    """The domain name at ``off`` (compression pointers followed) and the offset after it."""
    labels, after, hops = [], None, 0
    while True:
        size = msg[off]
        if size & 0xC0 == 0xC0:
            if after is None:
                after = off + 2
            off = ((size & 0x3F) << 8) | msg[off + 1]
            hops += 1
            assert hops < 32, "a DNS name compression pointer loops"
            continue
        if size == 0:
            return ".".join(labels).lower() + ".", (off + 1 if after is None else after)
        labels.append(msg[off + 1:off + 1 + size].decode("latin-1"))
        off += 1 + size


def _records(msg: bytes, off: int, count: int) -> tuple[list[dict], int]:
    out = []
    for _ in range(count):
        name, off = _name_at(msg, off)
        rtype, _cls, ttl, size = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        data = ".".join(str(b) for b in msg[off:off + size]) if rtype == 1 else None
        out.append({"name": name, "type": rtype, "ttl": ttl, "data": data})
        off += size
    return out, off


def _parse(msg: bytes) -> dict:
    qid, flags, qd, an, ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    off = 12
    questions = []
    for _ in range(qd):
        name, off = _name_at(msg, off)
        qtype, qclass = struct.unpack(">HH", msg[off:off + 4])
        off += 4
        questions.append((name, qtype, qclass))
    answers, off = _records(msg, off, an)
    authority, _ = _records(msg, off, ns)
    return {"id": qid, "response": bool(flags & 0x8000), "recursion_available": bool(flags & 0x80),
            "rcode": flags & 0xF, "questions": questions, "answers": answers,
            "authority": authority}


def _ask(ctx, lam, fn: str, name: str) -> dict:
    """One recursive A query sent from the function; every query is logged, answered or not."""
    qid, query = _query(name)
    reply = None
    try:
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps(
            {"query": base64.b64encode(query).decode()}).encode())
        body = json.loads(resp["Payload"].read())
        assert "FunctionError" not in resp, f"the relay function failed to run: {body!r}"
        assert body["ok"], f"the relay could not exchange the query for {name!r}: {body['error']!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="route53")
    parsed = _parse(reply)
    assert parsed["id"] == qid, f"reply id {parsed['id']} answers another query than {qid}"
    return parsed


def _poll(probe, done, what: str, budget_s: float = 180.0):
    deadline = time.monotonic() + budget_s
    while True:
        last = probe()
        if done(last):
            return last
        assert time.monotonic() < deadline, f"{what} within {budget_s}s; last answer {last!r}"
        time.sleep(2)


# Every target: the queries run from a function in the target, and on an emulator the runner sets up
# the tagged public zone (requires:dns-baseline) the check resolves under.
@tags(
    "axis:rejection",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """A published A record under the delegated domain is answered with its values by a public
    recursive resolver, and a sibling name nobody published is answered NXDOMAIN with the zone's SOA.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/dns-configuring.html
    """
    r53 = ctx.client("route53")
    lam = ctx.client("lambda")
    zone_id, apex = _baseline_zone(r53)

    label = ctx.unique_name("sim2real-r53dns-")
    published = f"{label}.{apex}"
    unpublished = f"{label}-none.{apex}"

    fn = _vantage(ctx)

    rrset = {"Name": published, "Type": "A", "TTL": _TTL,
             "ResourceRecords": [{"Value": v} for v in _VALUES]}
    change = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": rrset}]},
    )["ChangeInfo"]["Id"]
    ctx.on_cleanup(lambda: _delete_record(r53, zone_id, rrset))
    r53.get_waiter("resource_record_sets_changed").wait(
        Id=change, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    served = _poll(
        lambda: _ask(ctx, lam, fn, published),
        lambda ans: ans["rcode"] == 0 and bool(ans["answers"]),
        f"the resolver never answered the published name {published!r}",
    )
    assert served["response"] and served["recursion_available"], (
        f"the answer was not a recursive response: {served!r}"
    )
    assert served["questions"] == [(published.lower(), 1, 1)], (
        f"the question was not echoed: {served['questions']!r}"
    )
    got = sorted(a["data"] for a in served["answers"] if a["type"] == 1)
    assert got == sorted(_VALUES), f"the A answers were {got!r}, expected {sorted(_VALUES)!r}"
    assert all(a["name"] == published.lower() for a in served["answers"]), (
        f"an answer carries another owner name: {served['answers']!r}"
    )
    assert all(a["ttl"] <= _TTL for a in served["answers"]), (
        f"an answer TTL exceeds the record's {_TTL}: {served['answers']!r}"
    )

    missing = _ask(ctx, lam, fn, unpublished)
    assert missing["rcode"] == 3, f"the unpublished sibling was answered rcode {missing['rcode']!r}"
    assert missing["answers"] == [], f"the unpublished sibling has answers: {missing['answers']!r}"
    soa = [r for r in missing["authority"] if r["type"] == 6]
    assert [r["name"] for r in soa] == [apex.lower()], (
        f"the authority section holds SOA owners {[r['name'] for r in soa]!r}, expected the zone apex"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
