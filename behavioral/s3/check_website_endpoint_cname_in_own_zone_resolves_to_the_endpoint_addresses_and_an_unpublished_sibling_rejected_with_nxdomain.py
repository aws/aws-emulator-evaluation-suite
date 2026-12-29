"""website-endpoint-cname-in-own-zone-resolves-to-the-endpoint-addresses-and-an-unpublished-sibling-rejected-with-nxdomain."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import secrets
import struct
import time
import urllib.parse
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "website-endpoint-cname-in-own-zone-resolves-to-the-endpoint-addresses-and-an-unpublished-sibling-rejected-with-nxdomain"
GROUP = "website-endpoint-dns"
SERVICES = ["s3"]

_CNAME_TTL = 300
_TAG = [{"Key": "sim2real", "Value": "website-cname-dns"}]

# Regions whose website endpoint joins the Region with a dash; every other Region uses a dot.
_DASH_REGIONS = {
    "us-east-1", "us-west-1", "us-west-2", "ap-southeast-1", "ap-southeast-2",
    "ap-northeast-1", "eu-west-1", "sa-east-1", "us-gov-west-1",
}

# Sends one DNS message over TCP to the named server, or to the function's own resolver when no
# server is named, and returns the reply bytes or a description of what went wrong.
_RELAY = r'''
import base64
import socket


def _own_resolver():
    with open("/etc/resolv.conf") as conf:
        for line in conf:
            fields = line.split()
            if len(fields) >= 2 and fields[0] == "nameserver":
                return fields[1]
    raise RuntimeError("resolv.conf names no nameserver")


def _take(sock, size):
    got = b""
    while len(got) < size:
        part = sock.recv(size - len(got))
        if not part:
            raise ConnectionError("peer closed after %d of %d bytes" % (len(got), size))
        got += part
    return got


def handler(event, context):
    try:
        message = base64.b64decode(event["message"])
        server = event.get("server") or _own_resolver()
        with socket.create_connection((server, 53), timeout=8) as sock:
            sock.settimeout(8)
            sock.sendall(len(message).to_bytes(2, "big") + message)
            size = int.from_bytes(_take(sock, 2), "big")
            return {"reply": base64.b64encode(_take(sock, size)).decode()}
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc)}
'''

_TRUST_ONLY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

_RTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 28: "AAAA"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _until(probe, ready, *, budget_s: float, what: str):
    """Call ``probe`` every 2 s until ``ready`` accepts its value; raise when the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if ready(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last value {value!r}")
        time.sleep(2)


def _insync(r53, change_id: str, what: str) -> None:
    _until(lambda: r53.get_change(Id=change_id)["ChangeInfo"]["Status"],
           lambda status: status == "INSYNC", budget_s=240, what=f"{what} INSYNC")


def _cname_change(action: str, name: str, target: str) -> dict:
    return {"Changes": [{"Action": action, "ResourceRecordSet": {
        "Name": name, "Type": "CNAME", "TTL": _CNAME_TTL,
        "ResourceRecords": [{"Value": target}]}}]}


def _drop_cname(r53, zone_id: str, name: str, target: str) -> None:
    """Delete the CNAME when the zone still holds it, and wait for the deletion to apply."""
    try:
        sets = r53.list_resource_record_sets(
            HostedZoneId=zone_id, StartRecordName=name, StartRecordType="CNAME", MaxItems="1"
        )["ResourceRecordSets"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchHostedZone":
            return
        raise
    if not any(s["Name"].rstrip(".") == name and s["Type"] == "CNAME" for s in sets):
        return
    change = r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch=_cname_change("DELETE", name, target))
    _insync(r53, change["ChangeInfo"]["Id"], "the CNAME deletion")


def _relay_function(ctx) -> str:
    """A function outside any VPC, under a role holding only its trust policy, that relays DNS."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role_name = ctx.unique_name("sim2real-s3cn-role-")
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_TRUST_ONLY,
                               Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    function = ctx.unique_name("sim2real-s3cn-relay-")
    # Registered before the function exists, so it runs after the function's delete.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("relay.py", _RELAY)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=function, Runtime="python3.12", Handler="relay.handler",
                Role=role_arn, Code={"ZipFile": archive.getvalue()}, MemorySize=128, Timeout=30,
                Tags={"sim2real": "website-cname-dns"})
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** (attempt + 1), 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=function),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=function, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return function


def _a_query(name: str, *, recursive: bool) -> tuple[int, bytes]:
    """An A question for ``name``, with RD set only when ``recursive``; returns (id, message)."""
    qid = secrets.randbelow(0xFFFF) + 1
    qname = b"".join(bytes([len(label)]) + label.encode("ascii")
                     for label in name.rstrip(".").split(".")) + b"\x00"
    flags = 0x0100 if recursive else 0x0000
    return qid, struct.pack(">6H", qid, flags, 1, 0, 0, 0) + qname + struct.pack(">2H", 1, 1)


def _read_name(msg: bytes, pos: int) -> tuple[str, int]:
    """The name at ``pos``, compression pointers followed, and the offset just after it."""
    labels, end, jumps = [], None, 0
    while True:
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            if end is None:
                end = pos + 2
            pos = ((size & 0x3F) << 8) | msg[pos + 1]
            jumps += 1
            assert jumps < 40, "compression pointers loop in the DNS reply"
            continue
        if size == 0:
            return ".".join(labels).lower(), (pos + 1 if end is None else end)
        labels.append(msg[pos + 1:pos + 1 + size].decode("latin-1"))
        pos += 1 + size


def _decode(msg: bytes, qid: int) -> dict:
    """Header bits and the answer and authority records of a reply to query ``qid``."""
    rid, flags, qdcount, ancount, nscount, _arcount = struct.unpack(">6H", msg[:12])
    assert rid == qid, f"the reply carries id {rid}, the query sent {qid}"
    assert flags & 0x8000, f"the reply lacks the QR bit: flags 0x{flags:04x}"
    pos = 12
    for _ in range(qdcount):
        pos = _read_name(msg, pos)[1] + 4
    sections = {"answer": [], "authority": []}
    for section, count in (("answer", ancount), ("authority", nscount)):
        for _ in range(count):
            owner, pos = _read_name(msg, pos)
            rtype, _rclass, ttl, rdlen = struct.unpack(">HHIH", msg[pos:pos + 10])
            pos += 10
            kind = _RTYPES.get(rtype, f"TYPE{rtype}")
            if kind == "A":
                data = str(ipaddress.IPv4Address(msg[pos:pos + 4]))
            elif kind in ("CNAME", "NS", "SOA"):
                data = _read_name(msg, pos)[0]
            else:
                data = msg[pos:pos + rdlen].hex()
            sections[section].append({"name": owner, "type": kind, "ttl": ttl, "data": data})
            pos += rdlen
    return {"rcode": flags & 0x000F, "aa": bool(flags & 0x0400), **sections}


def _ask(ctx, function: str, name: str, *, server: str | None, service: str) -> dict:
    """One A query relayed through the function, logged whether or not a reply came back."""
    lam = ctx.client("lambda")
    qid, query = _a_query(name, recursive=server is None)
    reply = None
    try:
        out = lam.invoke(FunctionName=function, InvocationType="RequestResponse",
                         Payload=json.dumps({"message": base64.b64encode(query).decode(),
                                             "server": server or ""}).encode())
        body = json.loads(out["Payload"].read())
        assert not out.get("FunctionError"), f"the relay raised: {out.get('FunctionError')!r} {body!r}"
        assert "reply" in body, f"no DNS reply for {name} from {server or 'the own resolver'}: {body!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service=service)
    return _decode(reply, qid)


def _resolve_chain(ctx, function: str, name: str) -> dict:
    """``name`` resolved through the own resolver: its CNAME hops, the A set owned by the chain's
    last name, and the A set that last name answers when asked directly."""
    reply = _ask(ctx, function, name, server=None, service="s3")
    here, hops = name, [name]
    for _ in range(len(reply["answer"])):
        nxt = [a["data"] for a in reply["answer"] if a["type"] == "CNAME" and a["name"] == here]
        if not nxt:
            break
        assert len(nxt) == 1, f"{here} carries {len(nxt)} CNAME records: {reply['answer']!r}"
        here = nxt[0]
        hops.append(here)
    addresses = sorted(a["data"] for a in reply["answer"] if a["type"] == "A" and a["name"] == here)
    direct = []
    if reply["rcode"] == 0 and addresses:
        again = _ask(ctx, function, here, server=None, service="s3")
        direct = sorted(a["data"] for a in again["answer"] if a["type"] == "A" and a["name"] == here)
    return {"rcode": reply["rcode"], "hops": hops, "addresses": addresses, "direct": direct}


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A CNAME in a zone to a bucket's website endpoint is served as set, and its target resolves to
    the addresses its chain's last name answers; a sibling the zone never held answers NXDOMAIN.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteEndpoints.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html
    """
    s3, r53 = ctx.client("s3"), ctx.client("route53")
    zone = f"{ctx.unique_name('sim2real-s3cn-').lower()}.example.test"
    bucket = f"www.{zone}"

    s3.create_bucket(Bucket=bucket,
                     **({"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
                        if ctx.region != "us-east-1" else {}))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration={
        "IndexDocument": {"Suffix": "index.html"}})
    served = s3.get_bucket_website(Bucket=bucket)
    assert served["IndexDocument"] == {"Suffix": "index.html"}, f"website config read back {served!r}"

    joiner = "-" if ctx.region in _DASH_REGIONS else "."
    aws_url = f"http://{bucket}.s3-website{joiner}{ctx.region}.amazonaws.com"
    website_host = urllib.parse.urlsplit(ctx.s3_website_urls([aws_url], bucket)[0]).hostname.lower()

    created = r53.create_hosted_zone(
        Name=zone, CallerReference=ctx.unique_name("sim2real-s3cn-ref-"),
        HostedZoneConfig={"Comment": "sim2real website cname", "PrivateZone": False})
    zone_id = created["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(_teardown(lambda: r53.delete_hosted_zone(Id=zone_id), "NoSuchHostedZone"))
    _insync(r53, created["ChangeInfo"]["Id"], "the zone creation")
    name_servers = r53.get_hosted_zone(Id=zone_id)["DelegationSet"]["NameServers"]
    assert name_servers, f"the zone lists no name servers: {name_servers!r}"
    authority = name_servers[0].rstrip(".")

    change = r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch=_cname_change("CREATE", bucket, website_host))
    ctx.on_cleanup(lambda: _drop_cname(r53, zone_id, bucket, website_host))
    _insync(r53, change["ChangeInfo"]["Id"], "the CNAME creation")

    function = _relay_function(ctx)

    # The zone's own name server answers authoritatively with the CNAME exactly as set.
    held = _until(lambda: _ask(ctx, function, bucket, server=authority, service="route53"),
                  lambda r: r["rcode"] == 0 and r["answer"], budget_s=120,
                  what=f"{authority} answering {bucket}")
    assert held["aa"], f"the zone's name server answered {bucket} without the AA bit: {held!r}"
    assert held["answer"] == [{"name": bucket, "type": "CNAME", "ttl": _CNAME_TTL,
                               "data": website_host}], (
        f"{bucket} answered {held['answer']!r}, expected one CNAME to {website_host} "
        f"with TTL {_CNAME_TTL}")

    # The CNAME's target resolves through a chain to IPv4 addresses, and the name at the end of
    # that chain, asked directly of the same resolver, answers addresses among them.
    target = held["answer"][0]["data"]
    resolved = _until(lambda: _resolve_chain(ctx, function, target),
                      lambda r: r["addresses"] and set(r["addresses"]) & set(r["direct"]),
                      budget_s=120, what=f"{target} resolving to the addresses of its chain end")
    hops = resolved["hops"]
    assert not any(h == zone or h.endswith(f".{zone}") for h in hops[1:]), (
        f"the website endpoint's chain {hops!r} leads back into the zone {zone}")

    # A sibling the zone never held is refused with NXDOMAIN, the zone's SOA in the authority.
    sibling = f"absent-{secrets.token_hex(4)}.{zone}"
    missing = _ask(ctx, function, sibling, server=authority, service="route53")
    assert (missing["rcode"], missing["aa"], missing["answer"]) == (3, True, []), (
        f"{sibling} answered rcode {missing['rcode']!r} aa {missing['aa']!r} "
        f"answer {missing['answer']!r}, expected NXDOMAIN (3), authoritative, no answer")
    soa = [r for r in missing["authority"] if r["type"] == "SOA"]
    assert [r["name"] for r in soa] == [zone], (
        f"the NXDOMAIN for {sibling} carries authority {missing['authority']!r}, expected the "
        f"SOA of {zone}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
