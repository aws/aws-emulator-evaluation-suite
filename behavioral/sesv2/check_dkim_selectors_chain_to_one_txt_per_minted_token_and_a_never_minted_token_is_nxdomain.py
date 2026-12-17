"""dkim-selectors-chain-to-one-txt-per-minted-token-and-a-never-minted-token-is-nxdomain."""
from __future__ import annotations

import base64
import io
import json
import re
import secrets
import struct
import time
import zipfile

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import load_der_public_key

from behavioral_harness import tags

CHECK = "dkim-selectors-chain-to-one-txt-per-minted-token-and-a-never-minted-token-is-nxdomain"
GROUP = "identity-dns"
SERVICES = ["sesv2"]

_LABEL = "sesv2-dkim-dns"
_QTYPE = {"CNAME": 5, "SOA": 6, "TXT": 16}
_RCODE_NXDOMAIN = 3
_KEY_BITS = {"RSA_1024_BIT": 1024, "RSA_2048_BIT": 2048}

# Sends one DNS message over TCP to the named server, or to the function's own resolver.
_FORWARDER = r'''
import base64
import socket


def _system_resolver():
    with open("/etc/resolv.conf") as conf:
        for row in conf:
            words = row.split()
            if words[:1] == ["nameserver"] and len(words) > 1:
                return words[1]
    return None


def _read_exact(conn, count):
    data = b""
    while len(data) < count:
        piece = conn.recv(count - len(data))
        if not piece:
            raise EOFError("connection closed after %d of %d bytes" % (len(data), count))
        data += piece
    return data


def handler(event, context):
    try:
        target = event.get("server") or _system_resolver()
        if not target:
            return {"ok": False, "error": "no DNS server to ask"}
        wire = base64.b64decode(event["query"])
        conn = socket.create_connection((target, 53), timeout=6)
        try:
            conn.settimeout(6)
            conn.sendall(struct_len(wire) + wire)
            size = int.from_bytes(_read_exact(conn, 2), "big")
            answer = _read_exact(conn, size)
        finally:
            conn.close()
        return {"ok": True, "reply": base64.b64encode(answer).decode()}
    except Exception as exc:
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}


def struct_len(wire):
    return len(wire).to_bytes(2, "big")
'''

_ASSUME_BY_LAMBDA = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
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


def _forwarder(ctx) -> str:
    """A function outside any VPC whose role carries only its trust policy; returns its name."""
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    role_name = ctx.unique_name("sim2real-dkimdns-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_ASSUME_BY_LAMBDA,
        Description="sim2real DNS forwarder", Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("forwarder.py", _FORWARDER)
    fn = ctx.unique_name("sim2real-dkimdns-fn-")
    # A fresh role is not assumable at once and nothing reports when it becomes so.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn,
                Handler="forwarder.handler", Code={"ZipFile": archive.getvalue()},
                Timeout=30, MemorySize=128, Tags={"sim2real": _LABEL},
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


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def _read_name(msg: bytes, pos: int) -> tuple[str, int]:
    """The name at ``pos`` following compression pointers, and the offset just past it."""
    labels: list[str] = []
    resume = None
    jumps = 0
    while True:
        length = msg[pos]
        if length >= 0xC0:
            if resume is None:
                resume = pos + 2
            pos = ((length & 0x3F) << 8) | msg[pos + 1]
            jumps += 1
            assert jumps < 40, "a compression pointer in the reply loops"
        elif length == 0:
            return ".".join(labels).lower() + ".", resume if resume is not None else pos + 1
        else:
            labels.append(msg[pos + 1:pos + 1 + length].decode("latin-1"))
            pos += 1 + length


def _records(msg: bytes, pos: int, count: int) -> tuple[list[tuple], int]:
    rows = []
    for _ in range(count):
        owner, pos = _read_name(msg, pos)
        rtype, _klass, _ttl, rdlen = struct.unpack(">HHIH", msg[pos:pos + 10])
        pos += 10
        rdata = msg[pos:pos + rdlen]
        if rtype in (_QTYPE["CNAME"], _QTYPE["SOA"]):
            value = _read_name(msg, pos)[0]
        elif rtype == _QTYPE["TXT"]:
            chunks, i = [], 0
            while i < len(rdata):
                chunks.append(rdata[i + 1:i + 1 + rdata[i]].decode("latin-1"))
                i += 1 + rdata[i]
            value = tuple(chunks)
        else:
            value = rdata.hex()
        rows.append((owner, rtype, value))
        pos += rdlen
    return rows, pos


def _decode(msg: bytes) -> dict:
    ident, flags, qdcount, ancount, nscount, _arcount = struct.unpack(">HHHHHH", msg[:12])
    pos = 12
    for _ in range(qdcount):
        _qname, pos = _read_name(msg, pos)
        pos += 4
    answer, pos = _records(msg, pos, ancount)
    authority, _ = _records(msg, pos, nscount)
    return {"id": ident, "qr": bool(flags & 0x8000), "aa": bool(flags & 0x0400),
            "rcode": flags & 0xF, "answer": answer, "authority": authority}


def _exchange(ctx, lam, fn: str, name: str, qtype: str, server: str | None) -> dict:
    """One query from the function, recursion desired only toward its own resolver."""
    ident = secrets.randbits(16)
    flags = 0x0000 if server else 0x0100
    query = struct.pack(">HHHHHH", ident, flags, 1, 0, 0, 0) + _encode_name(name) + struct.pack(
        ">HH", _QTYPE[qtype], 1)
    reply = None
    try:
        payload = {"query": base64.b64encode(query).decode()}
        if server:
            payload["server"] = server
        out = lam.invoke(FunctionName=fn, Payload=json.dumps(payload).encode())
        body = json.loads(out["Payload"].read())
        assert "FunctionError" not in out, f"the forwarder function errored: {body!r}"
        assert body["ok"], f"the {qtype} query for {name!r} got no reply: {body['error']!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="sesv2")
    parsed = _decode(reply)
    assert parsed["qr"] and parsed["id"] == ident, (
        f"the reply to the {qtype} query for {name!r} is not its response: {parsed!r}"
    )
    return parsed


def _until(read, ready, what: str, budget_s: float = 120.0):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if ready(seen):
            return seen
        assert time.monotonic() < deadline, f"{what} within {budget_s}s; last read {seen!r}"
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Each Easy DKIM token's selector CNAME names its own target in the signing zone; SES answers
    that target with one TXT record, empty or a public key of the identity's current key length,
    and answers a token it never minted in the same zone with NXDOMAIN.

    Reference: https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_DkimAttributes.html
    Reference: https://docs.aws.amazon.com/ses/latest/dg/send-email-authentication-dkim-easy.html
    """
    sesv2, r53, lam = ctx.client("sesv2"), ctx.client("route53"), ctx.client("lambda")
    fn = _forwarder(ctx)

    domain = f"{ctx.unique_name('sim2real-dkimdns-')}.example.test".lower()
    zone_id = r53.create_hosted_zone(
        Name=domain, CallerReference=ctx.unique_name("sim2real-dkimdns-ref-"),
        HostedZoneConfig={"Comment": "sim2real DKIM selector zone", "PrivateZone": False},
    )["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda: r53.delete_hosted_zone(Id=zone_id), "NoSuchHostedZone"))
    servers = r53.get_hosted_zone(Id=zone_id)["DelegationSet"]["NameServers"]
    assert servers, "the new public hosted zone lists no name servers"

    sesv2.create_email_identity(EmailIdentity=domain, Tags=[{"Key": "sim2real", "Value": _LABEL}])
    ctx.on_cleanup(_teardown(lambda: sesv2.delete_email_identity(EmailIdentity=domain),
                             "NotFoundException"))
    dkim = sesv2.get_email_identity(EmailIdentity=domain)["DkimAttributes"]
    tokens = dkim["Tokens"]
    signing_zone = dkim["SigningHostedZone"].rstrip(".").lower()
    assert len(tokens) == 3 and len(set(tokens)) == 3, (
        f"an Easy DKIM domain identity carries three distinct tokens; got {tokens!r}"
    )
    assert all(re.fullmatch(r"[a-z0-9]{32}", t) for t in tokens), f"token shape: {tokens!r}"
    assert dkim["SigningAttributesOrigin"] == "AWS_SES", (
        f"a new domain identity signs with Easy DKIM; origin {dkim['SigningAttributesOrigin']!r}"
    )
    assert re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", signing_zone), (
        f"SigningHostedZone is not a DNS name: {signing_zone!r}"
    )
    assert dkim.get("CurrentSigningKeyLength") in _KEY_BITS, (
        f"CurrentSigningKeyLength must be one of {sorted(_KEY_BITS)}; "
        f"got {dkim.get('CurrentSigningKeyLength')!r}"
    )
    key_bits = _KEY_BITS[dkim["CurrentSigningKeyLength"]]

    selectors = {f"{t}._domainkey.{domain}.": f"{t}.{signing_zone}." for t in tokens}
    upserts = [
        {"Action": "UPSERT", "ResourceRecordSet": {
            "Name": owner, "Type": "CNAME", "TTL": 300, "ResourceRecords": [{"Value": target}]}}
        for owner, target in selectors.items()
    ]
    change = r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": upserts})["ChangeInfo"]["Id"]
    removals = [dict(c, Action="DELETE") for c in upserts]
    ctx.on_cleanup(_teardown(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": removals}), "NoSuchHostedZone"))
    _until(lambda: r53.get_change(Id=change.rsplit("/", 1)[-1])["ChangeInfo"]["Status"],
           lambda status: status == "INSYNC", "the selector CNAMEs did not reach INSYNC")

    answered = {}
    for owner, target in selectors.items():
        reply = _until(
            lambda o=owner: _exchange(ctx, lam, fn, o, "CNAME", servers[0]),
            lambda r: r["rcode"] == 0 and r["answer"],
            f"no CNAME answer for selector {owner!r}",
        )
        assert reply["aa"], f"the zone's name server answered {owner!r} without authority"
        assert reply["answer"] == [(owner, _QTYPE["CNAME"], target)], (
            f"selector {owner!r} must be answered with exactly its own CNAME {target!r}; "
            f"got {reply['answer']!r}"
        )
        answered[owner] = reply["answer"][0][2]
    assert len(set(answered.values())) == 3, f"selectors share a target: {answered!r}"

    # SES serves each minted token's name in its signing zone with exactly one TXT record, holding
    # either one empty string or the key as p=<base64 SubjectPublicKeyInfo>.
    for target in selectors.values():
        served = _until(
            lambda t=target: _exchange(ctx, lam, fn, t, "TXT", None),
            lambda r: r["rcode"] == 0 and r["answer"],
            f"no TXT answer at the signing-zone name {target!r}",
        )
        assert len(served["answer"]) == 1 and served["answer"][0][:2] == (target, _QTYPE["TXT"]), (
            f"the signing-zone name {target!r} must be answered with exactly one TXT record; "
            f"got {served['answer']!r}"
        )
        text = "".join(served["answer"][0][2])
        if text:
            assert text.startswith("p="), f"the TXT at {target!r} is not a DKIM key: {text!r}"
            key = load_der_public_key(base64.b64decode(text[2:], validate=True))
            assert isinstance(key, RSAPublicKey) and key.key_size == key_bits, (
                f"the key at {target!r} must be RSA of {key_bits} bits; "
                f"got {type(key).__name__} of {getattr(key, 'key_size', None)!r} bits"
            )
        else:
            assert served["answer"][0][2] == ("",), (
                f"an unkeyed token's TXT must hold one empty string; got {served['answer']!r}"
            )

    # A fresh token of the same shape, never minted, has no name in the signing zone.
    stranger = f"{secrets.token_hex(16)}.{signing_zone}."
    refused = _exchange(ctx, lam, fn, stranger, "TXT", None)
    assert refused["rcode"] == _RCODE_NXDOMAIN, (
        f"a never-minted token name must be NXDOMAIN (3); rcode {refused['rcode']!r}"
    )
    assert refused["answer"] == [], f"a never-minted token name was answered: {refused['answer']!r}"
    soa_owners = [row[0] for row in refused["authority"] if row[1] == _QTYPE["SOA"]]
    assert soa_owners == [f"{signing_zone}."], (
        f"the NXDOMAIN must carry the signing zone's SOA in authority; got {refused['authority']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
