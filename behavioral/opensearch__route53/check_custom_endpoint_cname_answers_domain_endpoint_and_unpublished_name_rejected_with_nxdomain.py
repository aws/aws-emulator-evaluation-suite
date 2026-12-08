"""custom-endpoint-cname-answers-domain-endpoint-and-unpublished-name-rejected-with-nxdomain."""
from __future__ import annotations

import base64
import datetime
import io
import ipaddress
import json
import re
import struct
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-endpoint-cname-answers-domain-endpoint-and-unpublished-name-rejected-with-nxdomain"
GROUP = "custom-endpoint-dns"
SERVICES = ["opensearch", "route53"]

_ENGINE = "OpenSearch_2.19"
_TAG = [{"Key": "sim2real", "Value": "custom-endpoint-dns"}]
_QTYPE_A, _QTYPE_CNAME, _QTYPE_SOA = 1, 5, 6
_RCODE_NOERROR, _RCODE_NXDOMAIN = 0, 3
_DOMAIN_READY_CAP_S = 1500.0
_DOMAIN_GONE_CAP_S = 900.0
_ANSWER_CAP_S = 180.0

# The relay forwards one DNS message over TCP to the server it is handed (a name server's
# hostname) or, when handed none, to the resolver its own resolv.conf names. It never judges.
_RELAY_SOURCE = '''
import base64
import socket


def _own_resolver():
    with open("/etc/resolv.conf") as conf:
        for line in conf:
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                return parts[1]
    return None


def _read_exact(conn, size):
    data = b""
    while len(data) < size:
        piece = conn.recv(size - len(data))
        if not piece:
            raise ConnectionError("the server closed the connection mid-reply")
        data += piece
    return data


def handler(event, context):
    server = event.get("server") or _own_resolver()
    if not server:
        return {"ok": False, "error": "no nameserver to ask"}
    message = base64.b64decode(event["query"])
    try:
        with socket.create_connection((server, 53), timeout=5) as conn:
            conn.sendall(len(message).to_bytes(2, "big") + message)
            size = int.from_bytes(_read_exact(conn, 2), "big")
            reply = _read_exact(conn, size)
    except OSError as exc:
        return {"ok": False, "error": type(exc).__name__ + ": " + str(exc)}
    return {"ok": True, "reply": base64.b64encode(reply).decode()}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code means gone."""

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


def _cap(ctx, seconds: float) -> float:
    """``seconds``, shortened to what the runner has left when it reports a budget."""
    left = ctx.time_left()
    if left is None:
        return seconds
    return max(1.0, min(seconds, left - 30.0))


def _poll(ctx, read, done, what: str, cap_s: float):
    """Read until ``done(value)``, backing off from 2 s to 30 s; raise naming the last read."""
    deadline = time.monotonic() + _cap(ctx, cap_s)
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + delay > deadline:
            raise AssertionError(f"{what} within {cap_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _encode_query(name: str, qtype: int, *, recursion: bool) -> tuple[int, bytes]:
    """A one-question DNS query for ``name``; RD set only when the server is to recurse."""
    qid = (uuid.uuid4().int & 0xFFFE) + 1
    flags = 0x0100 if recursion else 0x0000
    header = struct.pack(">HHHHHH", qid, flags, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split("."))
    return qid, header + qname + b"\x00" + struct.pack(">HH", qtype, 1)


def _read_name(msg: bytes, pos: int) -> tuple[str, int]:
    """The domain name at ``pos`` with compression pointers followed, and the offset after it."""
    labels: list[str] = []
    end = None
    jumps = 0
    while True:
        length = msg[pos]
        if length & 0xC0 == 0xC0:
            jumps += 1
            assert jumps < 40, "a compression pointer in the reply loops"
            if end is None:
                end = pos + 2
            pos = ((length & 0x3F) << 8) | msg[pos + 1]
            continue
        if length == 0:
            return ".".join(labels).lower(), (pos + 1 if end is None else end)
        labels.append(msg[pos + 1:pos + 1 + length].decode("ascii"))
        pos += 1 + length


def _decode_reply(msg: bytes) -> dict:
    """Header bits, RCODE and the answer and authority records of a DNS reply."""
    qid, flags, qd, an, ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    pos = 12
    for _ in range(qd):
        _, pos = _read_name(msg, pos)
        pos += 4
    sections: dict[str, list] = {"answers": [], "authority": []}
    for section, count in (("answers", an), ("authority", ns)):
        for _ in range(count):
            owner, pos = _read_name(msg, pos)
            rtype, _rclass, ttl, rdlen = struct.unpack(">HHIH", msg[pos:pos + 10])
            pos += 10
            rdata = msg[pos:pos + rdlen]
            if rtype == _QTYPE_A:
                data = str(ipaddress.IPv4Address(rdata))
            elif rtype in (_QTYPE_CNAME, _QTYPE_SOA):
                data, _ = _read_name(msg, pos)
            else:
                data = rdata.hex()
            sections[section].append({"name": owner, "type": rtype, "ttl": ttl, "data": data})
            pos += rdlen
    return {"id": qid, "qr": bool(flags & 0x8000), "aa": bool(flags & 0x0400),
            "rcode": flags & 0x000F, **sections}


def _ask(ctx, lam, fn: str, name: str, qtype: int, *, server: str, service: str) -> dict:
    """Send one query through the relay, logging it answered or not, and decode the reply."""
    qid, query = _encode_query(name, qtype, recursion=not server)
    reply = None
    try:
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps(
            {"query": base64.b64encode(query).decode(), "server": server}).encode())
        body = json.loads(resp["Payload"].read())
        assert "FunctionError" not in resp, f"the relay function did not run cleanly: {body!r}"
        assert body.get("ok"), f"the relay could not exchange a query for {name!r}: {body!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service=service)
    decoded = _decode_reply(reply)
    assert decoded["id"] == qid and decoded["qr"], (
        f"the reply for {name!r} is not the answer to query {qid}: id {decoded['id']}")
    return decoded


def _relay(ctx, iam, lam, logs) -> str:
    """A function outside any VPC whose role carries only its trust policy; returns its name."""
    fn = ctx.unique_name("sim2real-xsvc-dns-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=fn, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=fn), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(fn)}", role_arn), (
        f"CreateRole returned a role ARN of unexpected shape for {fn!r}")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _RELAY_SOURCE)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    delay = 2.0
    for attempt in range(8):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=20, MemorySize=128,
                Tags={"sim2real": "custom-endpoint-dns"})["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created role is not assumable by Lambda until it propagates.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:lambda:{ctx.region}:{ctx.account}:function:{re.escape(fn)}", fn_arn), (
        f"CreateFunction returned a function ARN of unexpected shape for {fn!r}")
    _poll(ctx, lambda: lam.get_function(FunctionName=fn)["Configuration"]["State"],
          lambda state: state == "Active", "the relay function never became Active", 300.0)
    return fn


def _zone(ctx, r53, apex: str) -> tuple[str, list[str]]:
    """A public hosted zone for ``apex``; returns its id and its own name servers."""
    created = r53.create_hosted_zone(
        Name=apex, CallerReference=ctx.unique_name("sim2real-zone-"),
        HostedZoneConfig={"Comment": "sim2real custom endpoint zone", "PrivateZone": False})
    zone_id = created["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: r53.delete_hosted_zone(Id=zone_id), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]+", zone_id), (
        f"CreateHostedZone returned a zone id of unexpected shape: {zone_id!r}")
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id.split("/")[-1],
                                 AddTags=_TAG)
    servers = r53.get_hosted_zone(Id=zone_id)["DelegationSet"]["NameServers"]
    assert servers, f"the zone for {apex!r} lists no name servers"
    return zone_id, servers


def _certificate(ctx, acm, host: str) -> str:
    """A self-signed RSA-2048 certificate naming ``host``, imported into ACM."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(start).not_valid_after(start + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            .sign(key, hashes.SHA256()))
    arn = acm.import_certificate(
        Certificate=cert.public_bytes(serialization.Encoding.PEM),
        PrivateKey=key.private_bytes(serialization.Encoding.PEM,
                                     serialization.PrivateFormat.TraditionalOpenSSL,
                                     serialization.NoEncryption()),
        Tags=_TAG)["CertificateArn"]
    ctx.on_cleanup(lambda: _delete_certificate(acm, arn))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:acm:{ctx.region}:{ctx.account}:certificate/[0-9a-f-]{{36}}", arn), (
        "ImportCertificate returned a certificate ARN of unexpected shape")
    return arn


def _delete_certificate(acm, arn: str) -> None:
    """Delete the certificate, waiting with backoff while ACM still lists the deleted domain."""
    delay = 2.0
    for attempt in range(10):
        try:
            acm.delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 60.0)


def _describe_outcome(osc, name: str) -> tuple[str, str]:
    """``(code, message)`` of DescribeDomain for ``name``; ``("Described", status)`` on success."""
    try:
        status = osc.describe_domain(DomainName=name)["DomainStatus"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return "Described", f"Deleted={status.get('Deleted')!r}"


def _delete_domain_and_wait(ctx, osc, name: str):
    """Delete the domain and poll until DescribeDomain no longer finds it."""
    try:
        osc.delete_domain(DomainName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return _poll(ctx, lambda: _describe_outcome(osc, name), lambda got: got[0] != "Described",
                 f"domain {name!r} still described after DeleteDomain", _DOMAIN_GONE_CAP_S)


def _domain(ctx, osc, name: str, custom: str, cert_arn: str) -> dict:
    """A one-node public domain whose custom endpoint is ``custom``; returns its ready status."""
    delay = 2.0
    for attempt in range(6):
        try:
            osc.create_domain(
                DomainName=name, EngineVersion=_ENGINE,
                ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1,
                               "ZoneAwarenessEnabled": False},
                EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
                NodeToNodeEncryptionOptions={"Enabled": True},
                EncryptionAtRestOptions={"Enabled": True},
                DomainEndpointOptions={"EnforceHTTPS": True, "CustomEndpointEnabled": True,
                                       "CustomEndpoint": custom,
                                       "CustomEndpointCertificateArn": cert_arn},
                TagList=_TAG)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == 5:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 60.0)
    ctx.on_cleanup(lambda: _delete_domain_and_wait(ctx, osc, name))
    return _poll(ctx, lambda: osc.describe_domain(DomainName=name)["DomainStatus"],
                 lambda st: bool(st.get("Endpoint")) and not st.get("Processing"),
                 f"domain {name!r} never published its endpoint", _DOMAIN_READY_CAP_S)


def _chain_end(answers: list, name: str) -> str:
    """The name reached from ``name`` by following the CNAME records in ``answers``."""
    targets = {a["name"]: a["data"] for a in answers if a["type"] == _QTYPE_CNAME}
    seen = set()
    while name in targets and name not in seen:
        seen.add(name)
        name = targets[name]
    return name


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:representation",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A custom endpoint's CNAME in its own zone names the domain endpoint, whose own A records a
    resolver returns, while an unpublished name in that zone is answered NXDOMAIN.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/customendpoint.html
    """
    osc = ctx.client("opensearch")
    r53 = ctx.client("route53")
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-xsvc-")
    apex = f"{name}.example.test"
    custom = f"search.{apex}"
    unpublished = f"absent.{apex}"

    fn = _relay(ctx, ctx.client("iam"), lam, ctx.client("logs"))
    zone_id, servers = _zone(ctx, r53, apex)
    cert_arn = _certificate(ctx, ctx.client("acm"), custom)
    status = _domain(ctx, osc, name, custom, cert_arn)

    opts = status["DomainEndpointOptions"]
    got = {k: opts.get(k) for k in ("CustomEndpointEnabled", "CustomEndpoint",
                                    "CustomEndpointCertificateArn")}
    want = {"CustomEndpointEnabled": True, "CustomEndpoint": custom,
            "CustomEndpointCertificateArn": cert_arn}
    assert got == want, f"the domain reports custom endpoint options {got!r}, expected {want!r}"
    endpoint = status["Endpoint"].rstrip(".").lower()
    assert re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", endpoint), (
        f"the domain endpoint {endpoint!r} is not a host name")

    record = {"Name": custom, "Type": "CNAME", "TTL": 60, "ResourceRecords": [{"Value": endpoint}]}
    change = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={
        "Changes": [{"Action": "CREATE", "ResourceRecordSet": record}]})["ChangeInfo"]
    ctx.on_cleanup(_teardown(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": [
            {"Action": "DELETE", "ResourceRecordSet": record}]}), "InvalidChangeBatch"))
    assert re.fullmatch(r"/change/[A-Z0-9]+", change["Id"]), (
        f"ChangeResourceRecordSets returned a change id of unexpected shape: {change['Id']!r}")
    _poll(ctx, lambda: r53.get_change(Id=change["Id"])["ChangeInfo"]["Status"],
          lambda s: s == "INSYNC", "the CNAME change never reached INSYNC", 300.0)

    server = servers[0]
    cname_reply = _poll(
        ctx, lambda: _ask(ctx, lam, fn, custom, _QTYPE_A, server=server, service="route53"),
        lambda r: r["rcode"] == _RCODE_NOERROR and r["answers"],
        f"the zone's name server never answered {custom!r}", _ANSWER_CAP_S)
    assert cname_reply["aa"], f"the zone's answer for {custom!r} is not authoritative"
    cnames = [(a["name"], a["data"]) for a in cname_reply["answers"] if a["type"] == _QTYPE_CNAME]
    assert cnames == [(custom, endpoint)], (
        f"the custom endpoint answered CNAME records {cnames!r}, expected one to the domain endpoint")

    resolved = _poll(
        ctx, lambda: _ask(ctx, lam, fn, endpoint, _QTYPE_A, server="", service="opensearch"),
        lambda r: r["rcode"] == _RCODE_NOERROR and any(
            a["type"] == _QTYPE_A for a in r["answers"]),
        "the resolver never answered A records for the domain endpoint", _ANSWER_CAP_S)
    end = _chain_end(resolved["answers"], endpoint)
    a_records = [a for a in resolved["answers"] if a["type"] == _QTYPE_A]
    owners = sorted({a["name"] for a in a_records})
    assert owners == [end], (
        f"the A records belong to {owners!r}, not to the end of the endpoint's chain {end!r}")

    missing = _ask(ctx, lam, fn, unpublished, _QTYPE_A, server=server, service="route53")
    assert missing["rcode"] == _RCODE_NXDOMAIN, (
        f"the unpublished name answered RCODE {missing['rcode']}, expected NXDOMAIN (3)")
    assert missing["aa"] and missing["answers"] == [], (
        f"the NXDOMAIN for {unpublished!r} is not an empty authoritative answer: {missing!r}")
    soa = [a["name"] for a in missing["authority"] if a["type"] == _QTYPE_SOA]
    assert soa == [apex], f"the NXDOMAIN carries SOA owners {soa!r}, expected the zone apex"

    gone = _delete_domain_and_wait(ctx, osc, name)
    assert gone == ("ResourceNotFoundException", f"Domain not found: {name}"), (
        f"DescribeDomain after DeleteDomain answered {gone!r}")
    try:
        osc.update_domain_config(DomainName=name,
                                 SnapshotOptions={"AutomatedSnapshotStartHour": 5})
        raise AssertionError(f"UpdateDomainConfig on the deleted domain {name!r} succeeded")
    except ClientError as exc:
        dead = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert dead == ("ResourceNotFoundException", f"Domain not found: {name}"), (
        f"UpdateDomainConfig on the deleted domain answered {dead!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
