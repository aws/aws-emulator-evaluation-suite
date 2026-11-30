"""sesv2-unpublished-dkim-token-names-in-a-delegated-zone-are-nxdomain."""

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

CHECK = "sesv2-unpublished-dkim-token-names-in-a-delegated-zone-are-nxdomain"
GROUP = "identity-dns-records"
SERVICES = ["route53", "sesv2"]

_BASELINE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_SCENARIO = "sesv2-dkim-absent"
_TTL = 60
_QTYPES = {"MX": 15, "SOA": 6, "CNAME": 5, "TXT": 16}

_RELAY_SRC = r"""
import base64
import socket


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
        msg = base64.b64decode(event["query"])
        sock = socket.create_connection((event["server"], 53), timeout=5)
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
"""

_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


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


def _delete_records(r53, zone_id, rrsets) -> None:
    """Delete the record sets in one batch; a batch whose records are all gone is tolerated."""
    try:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": r} for r in rrsets]},
        )
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "InvalidChangeBatch" and "but it was not found" in err["Message"]:
            return
        raise


def _publish(ctx, r53, zone_id, rrsets) -> None:
    """Create the record sets, register their deletion first, and wait until the change is INSYNC."""
    change = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": r} for r in rrsets]},
    )["ChangeInfo"]["Id"]
    ctx.on_cleanup(lambda: _delete_records(r53, zone_id, rrsets))
    r53.get_waiter("resource_record_sets_changed").wait(
        Id=change, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _baseline_zone(r53):
    """(zone id, apex name with the trailing dot, name servers) of the tagged public zone."""
    for page in r53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            found = r53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)[
                "ResourceTagSet"
            ]["Tags"]
            if _BASELINE_TAG in found:
                servers = r53.get_hosted_zone(Id=zone_id)["DelegationSet"]["NameServers"]
                return zone_id, zone["Name"], servers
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

    role = ctx.unique_name("sim2real-sesdns-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_TRUST,
        Description="sim2real relay role",
        Tags=[{"Key": "sim2real", "Value": _SCENARIO}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-sesdns-fn-")
    # A new role is not assumable at once and no read reports when it is, so the first use retries.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn,
                Runtime="python3.12",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": _zip(_RELAY_SRC)},
                Timeout=30,
                MemorySize=128,
                Tags={"sim2real": _SCENARIO},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (
                err["Code"] != "InvalidParameterValueException"
                or "cannot be assumed" not in err["Message"]
                or attempt == 9
            ):
                raise
            time.sleep(min(2**attempt, 15))
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return fn


def _query(name: str, qtype: str) -> tuple[int, bytes]:
    """A query for ``name`` with recursion not desired: (transaction id, message)."""
    qid = secrets.randbits(16)
    qname = (
        b"".join(
            bytes([len(label)]) + label.encode("ascii") for label in name.rstrip(".").split(".")
        )
        + b"\x00"
    )
    return qid, struct.pack(">HHHHHH", qid, 0, 1, 0, 0, 0) + qname + struct.pack(
        ">HH", _QTYPES[qtype], 1
    )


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
        labels.append(msg[off + 1 : off + 1 + size].decode("latin-1"))
        off += 1 + size


def _rdata(msg: bytes, rtype: int, off: int, size: int):
    """The record data as a comparable value: a name, (preference, name) or a tuple of strings."""
    if rtype == 5:
        return _name_at(msg, off)[0]
    if rtype == 15:
        return struct.unpack(">H", msg[off : off + 2])[0], _name_at(msg, off + 2)[0]
    if rtype == 16:
        strings, pos = [], off
        while pos < off + size:
            strings.append(msg[pos + 1 : pos + 1 + msg[pos]].decode("latin-1"))
            pos += 1 + msg[pos]
        return tuple(strings)
    return None


def _records(msg: bytes, off: int, count: int) -> tuple[list[dict], int]:
    out = []
    for _ in range(count):
        name, off = _name_at(msg, off)
        rtype, _cls, ttl, size = struct.unpack(">HHIH", msg[off : off + 10])
        off += 10
        out.append({"name": name, "type": rtype, "ttl": ttl, "data": _rdata(msg, rtype, off, size)})
        off += size
    return out, off


def _parse(msg: bytes) -> dict:
    qid, flags, qd, an, ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    off = 12
    questions = []
    for _ in range(qd):
        name, off = _name_at(msg, off)
        qtype, qclass = struct.unpack(">HH", msg[off : off + 4])
        off += 4
        questions.append((name, qtype, qclass))
    answers, off = _records(msg, off, an)
    authority, _ = _records(msg, off, ns)
    return {
        "id": qid,
        "authoritative": bool(flags & 0x400),
        "rcode": flags & 0xF,
        "questions": questions,
        "answers": answers,
        "authority": authority,
    }


def _ask(ctx, lam, fn: str, server: str, name: str, qtype: str) -> dict:
    """One query sent from the function to ``server``; every query is logged, answered or not."""
    qid, query = _query(name, qtype)
    reply = None
    try:
        resp = lam.invoke(
            FunctionName=fn,
            Payload=json.dumps(
                {"query": base64.b64encode(query).decode(), "server": server}
            ).encode(),
        )
        body = json.loads(resp["Payload"].read())
        assert "FunctionError" not in resp, f"the relay function failed to run: {body!r}"
        assert body["ok"], f"the relay could not exchange the query for {name!r}: {body['error']!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="route53")
    parsed = _parse(reply)
    assert parsed["id"] == qid, f"reply id {parsed['id']} answers another query than {qid}"
    assert parsed["questions"] == [(name.lower(), _QTYPES[qtype], 1)], (
        f"the question was not echoed: {parsed['questions']!r}"
    )
    return parsed


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """With only one of an identity's three Easy DKIM token CNAMEs published, the zone's name server
    serves that one with its own target and answers NXDOMAIN with the zone's SOA for the other two.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/send-email-authentication-dkim-easy.html
    """
    ses = ctx.client("sesv2")
    r53 = ctx.client("route53")
    lam = ctx.client("lambda")
    zone_id, apex, servers = _baseline_zone(r53)
    server = servers[0]

    domain = f"{ctx.unique_name('sim2real-sesdns-')}.{apex.rstrip('.')}".lower()
    created = ses.create_email_identity(
        EmailIdentity=domain, Tags=[{"Key": "sim2real", "Value": _SCENARIO}]
    )
    ctx.on_cleanup(
        _teardown(lambda: ses.delete_email_identity(EmailIdentity=domain), "NotFoundException")
    )
    tokens = created["DkimAttributes"]["Tokens"]
    assert len(tokens) == 3 and len(set(tokens)) == 3, (
        f"expected three distinct Easy DKIM tokens, got {len(tokens)} with {len(set(tokens))} distinct"
    )
    fn = _vantage(ctx)

    published, absent = tokens[0], tokens[1:]
    _publish(
        ctx,
        r53,
        zone_id,
        [
            {
                "Name": f"{published}._domainkey.{domain}.",
                "Type": "CNAME",
                "TTL": _TTL,
                "ResourceRecords": [{"Value": f"{published}.dkim.amazonses.com"}],
            },
        ],
    )

    name = f"{published}._domainkey.{domain}."
    ok = _ask(ctx, lam, fn, server, name, "CNAME")
    assert ok["rcode"] == 0 and ok["authoritative"], f"the published token was not served: {ok!r}"
    assert [(a["name"], a["type"], a["data"]) for a in ok["answers"]] == [
        (name, 5, f"{published}.dkim.amazonses.com.")
    ], f"the published token's answer was {ok['answers']!r}"

    for token in absent:
        missing = f"{token}._domainkey.{domain}."
        ans = _ask(ctx, lam, fn, server, missing, "CNAME")
        assert ans["rcode"] == 3 and ans["authoritative"], (
            f"the unpublished token name {missing!r} was answered rcode {ans['rcode']}"
        )
        assert ans["answers"] == [], f"the unpublished token name has answers: {ans['answers']!r}"
        assert [r["name"] for r in ans["authority"] if r["type"] == 6] == [apex.lower()], (
            f"the authority section of {missing!r} does not hold the zone's SOA: {ans['authority']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
