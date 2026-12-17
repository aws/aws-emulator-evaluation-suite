"""route53-alias-to-distribution-answers-edge-addresses-and-names-the-wrong-target-zone-is-refused."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import struct
import time
import zipfile
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route53-alias-to-distribution-answers-edge-addresses-and-names-the-wrong-target-zone-is-refused"
GROUP = "distribution-alias"
SERVICES = ["cloudfront", "route53"]

# A function outside any VPC with a trust-only role forwards one query over TCP port 53, either to
# a named server or to the resolver the function itself is configured with, and returns the reply.
_RELAY_SRC = '''\
import base64
import socket


def _configured_resolver():
    with open("/etc/resolv.conf") as conf:
        for line in conf:
            words = line.split()
            if len(words) >= 2 and words[0] == "nameserver":
                return words[1]
    raise RuntimeError("the function has no resolver configured")


def _take(sock, count):
    buf = b""
    while len(buf) < count:
        part = sock.recv(count - len(buf))
        if not part:
            raise ConnectionError("closed after %d of %d bytes" % (len(buf), count))
        buf += part
    return buf


def handler(event, context):
    try:
        host = event.get("server")
        target = socket.gethostbyname(host) if host else _configured_resolver()
        wire = base64.b64decode(event["query"])
        with socket.create_connection((target, 53), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(len(wire).to_bytes(2, "big") + wire)
            size = int.from_bytes(_take(sock, 2), "big")
            return {"reply": base64.b64encode(_take(sock, size)).decode()}
    except Exception as exc:
        return {"error": "%s: %s" % (type(exc).__name__, exc)}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_QTYPE = {"A": 1, "CNAME": 5, "SOA": 6, "AAAA": 28}

_DEPLOY_WAIT_S = 1500.0
_DNS_WAIT_S = 300.0


def _teardown(undo, *not_found):
    """A cleanup that runs ``undo()`` and returns only when the resource is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s):
    """A wait's limit: ``cap_s``, held below the time the runner has left."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(ctx, read, ready, what, cap_s):
    """Read until ``ready(value)``; fail with the last value when the limit passes."""
    limit = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + limit
    delay = 2.0
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {limit:.0f}s; last value {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _make_origin_bucket(ctx):
    """A private bucket for the distribution's origin; returns its regional domain name."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cfdns-bkt-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return f"{bucket}.s3.{ctx.region}.amazonaws.com"


def _remove_distribution(ctx, cf, dist_id):
    """Disable the distribution, wait until that is deployed, then delete it."""
    got = cf.get_distribution_config(Id=dist_id)
    config = got["DistributionConfig"]
    if config["Enabled"]:
        config["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=got["ETag"], DistributionConfig=config)
    _poll(ctx, lambda: cf.get_distribution(Id=dist_id)["Distribution"],
          lambda d: d["Status"] == "Deployed" and not d["DistributionConfig"]["Enabled"],
          "the disabled distribution deployed", _DEPLOY_WAIT_S)
    cf.delete_distribution(Id=dist_id, IfMatch=cf.get_distribution(Id=dist_id)["ETag"])


def _make_distribution(ctx, cf, origin_domain, ipv6):
    """An enabled distribution over the origin; returns (id, domain name)."""
    config = {
        "CallerReference": ctx.unique_name("ref-"),
        "Comment": "sim2real dns answers",
        "Enabled": True,
        "IsIPV6Enabled": ipv6,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "origin", "DomainName": origin_domain,
            "S3OriginConfig": {"OriginAccessIdentity": ""},
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "origin",
            "ViewerProtocolPolicy": "allow-all",
            # the managed CachingDisabled policy
            "CachePolicyId": "4135ea2d-6df8-44a3-9df3-4b5a84be39ad",
        },
    }
    made = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": config,
        "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
    })["Distribution"]
    ctx.on_cleanup(_teardown(lambda dist_id=made["Id"]: _remove_distribution(ctx, cf, dist_id),
                             "NoSuchDistribution"))
    return made["Id"], made["DomainName"]


def _make_vantage(ctx):
    """A relay function with a role that holds only a trust policy; returns its name."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    role = ctx.unique_name("sim2real-cfdns-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("index.py", _RELAY_SRC)
    fn = ctx.unique_name("sim2real-cfdns-fn-")
    # A new role cannot be assumed at once and no read says when it can, so creation retries.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": archive.getvalue()}, Timeout=20, Tags={"sim2real": CHECK},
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


def _name_at(msg, pos):
    """The name at ``pos`` with compression followed: (lower-case name, offset after it)."""
    labels, after = [], None
    for _ in range(64):
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            after = pos + 2 if after is None else after
            pos = ((size & 0x3F) << 8) | msg[pos + 1]
        elif size == 0:
            return ".".join(labels).lower() + ".", pos + 1 if after is None else after
        else:
            labels.append(msg[pos + 1:pos + 1 + size].decode("ascii"))
            pos += 1 + size
    raise AssertionError("a name in the reply never ends")


def _rows(msg, pos, count):
    rows = []
    for _ in range(count):
        owner, pos = _name_at(msg, pos)
        rtype, _klass, ttl, size = struct.unpack(">HHIH", msg[pos:pos + 10])
        pos += 10
        rows.append({"owner": owner, "type": rtype, "ttl": ttl, "rdata": msg[pos:pos + size]})
        pos += size
    return rows, pos


def _ask(ctx, lam, fn, name, qtype, service, server=None):
    """Send one query from the function and parse the reply.

    With ``server`` the query goes to that name server with recursion off; without it the query
    goes to the function's own resolver with recursion desired.
    """
    flags = 0 if server else 0x0100
    labels = name.rstrip(".").split(".")
    question = b"".join(bytes([len(x)]) + x.encode("ascii") for x in labels) + b"\0"
    query = (struct.pack(">HHHHHH", zlib.crc32(f"{name}/{qtype}".encode()) & 0xFFFF, flags,
                         1, 0, 0, 0) + question + struct.pack(">HH", _QTYPE[qtype], 1))
    reply = None
    try:
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps(
            {"server": server, "query": base64.b64encode(query).decode()}).encode())
        body = json.loads(resp["Payload"].read())
        assert "FunctionError" not in resp, f"the relay function failed: {body!r}"
        assert "reply" in body, f"the relay could not complete the {qtype} query: {body!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service=service)
    qid, bits, qdcount, ancount, nscount, _arcount = struct.unpack(">HHHHHH", reply[:12])
    assert qid == struct.unpack(">H", query[:2])[0], f"reply id {qid} is not the query's"
    pos = 12
    questions = []
    for _ in range(qdcount):
        qname, pos = _name_at(reply, pos)
        questions.append((qname, struct.unpack(">HH", reply[pos:pos + 4])[0]))
        pos += 4
    answers, pos = _rows(reply, pos, ancount)
    authority, _end = _rows(reply, pos, nscount)
    return {"rcode": bits & 15, "aa": bool(bits & 0x400), "questions": questions,
            "answers": answers, "authority": authority}


def _addresses(reply, qtype):
    """The addresses a reply's answers of ``qtype`` carry, each parsed from its raw bytes."""
    size = {"A": 4, "AAAA": 16}[qtype]
    rows = [r for r in reply["answers"] if r["type"] == _QTYPE[qtype]]
    for row in rows:
        assert len(row["rdata"]) == size, (
            f"a {qtype} answer carries {len(row['rdata'])} bytes, expected {size}")
    return [ipaddress.ip_address(r["rdata"]) for r in rows]


_ALIAS_ZONE = "Z2FDTNDATAQYW2"  # the fixed hosted zone id Route 53 documents for CloudFront aliases


def _drop_zone(r53, zone_id):
    """Delete the zone's own records, then the zone."""
    sets = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        sets.extend(s for s in page["ResourceRecordSets"] if s["Type"] not in ("NS", "SOA"))
    if sets:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": s} for s in sets]},
        )
    r53.delete_hosted_zone(Id=zone_id)


def _make_zone(ctx, r53):
    """A public zone under a reserved name; returns (zone id, apex, name servers)."""
    apex = f"{ctx.unique_name('sim2real-cfdns-')}.example.test."
    made = r53.create_hosted_zone(
        Name=apex, CallerReference=ctx.unique_name("ref-"),
        HostedZoneConfig={"PrivateZone": False},
    )
    zone_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop_zone(r53, zone_id), "NoSuchHostedZone"))
    r53.change_tags_for_resource(
        ResourceType="hostedzone", ResourceId=zone_id.rsplit("/", 1)[-1],
        AddTags=[{"Key": "sim2real", "Value": CHECK}],
    )
    return zone_id, apex, made["DelegationSet"]["NameServers"]


def _alias(name, qtype, domain, health):
    return {"Name": name, "Type": qtype, "AliasTarget": {
        "HostedZoneId": _ALIAS_ZONE, "DNSName": domain, "EvaluateTargetHealth": health}}


def _change(r53, zone_id, rrsets):
    """Create every record set in one batch; returns the change id."""
    return r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": s} for s in rrsets]},
    )["ChangeInfo"]["Id"]


def _refusal(call):
    """The (code, message) of the error ``call`` raises; a call that succeeds raises."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call was accepted, expected it to be refused")


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A zone's name server answers an A query for an alias to a distribution with edge addresses;
    an alias that names another hosted zone as the target's zone is refused and never served.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resource-record-sets-values-alias.html
    """
    cf = ctx.client("cloudfront")
    r53 = ctx.client("route53")
    lam = ctx.client("lambda")
    origin = _make_origin_bucket(ctx)
    fn = _make_vantage(ctx)
    _dist_id, domain = _make_distribution(ctx, cf, origin, True)
    zone_id, apex, servers = _make_zone(ctx, r53)
    server = sorted(servers)[0]
    served, refused = f"site.{apex}", f"wrong.{apex}"

    change_id = _change(r53, zone_id, [_alias(served, "A", domain, False)])
    status = _poll(ctx, lambda: r53.get_change(Id=change_id)["ChangeInfo"]["Status"],
                   lambda s: s == "INSYNC", "the alias change INSYNC", _DNS_WAIT_S)
    assert status == "INSYNC", f"the change ended as {status!r}"

    v4 = _poll(ctx, lambda: _ask(ctx, lam, fn, served, "A", "route53", server),
               lambda r: r["rcode"] == 0 and r["answers"], "an A answer for the alias", _DNS_WAIT_S)
    assert v4["aa"] is True, "the zone's own name server did not set the AA bit"
    kinds = {r["type"] for r in v4["answers"]}
    assert kinds == {_QTYPE["A"]}, f"the A answer held record types {sorted(kinds)!r}"
    owners = {r["owner"] for r in v4["answers"]}
    assert owners == {served}, f"the A answers were owned by {sorted(owners)!r}, not {served!r}"
    assert _addresses(v4, "A"), f"the A answer held no address: {v4['answers']!r}"

    wrong_zone_id = zone_id.rsplit("/", 1)[-1]
    wrong = _alias(refused, "A", domain, False)
    wrong["AliasTarget"]["HostedZoneId"] = wrong_zone_id
    code, message = _refusal(lambda: _change(r53, zone_id, [wrong]))
    assert code == "InvalidChangeBatch", f"the wrong target zone was refused with {code!r}"
    expected = (f"[Tried to create an alias that targets {domain}., type A in zone "
                f"{wrong_zone_id}, but the alias target name does not lie within the target zone]")
    assert message == expected, f"refusal message {message!r}, expected {expected!r}"

    none = _ask(ctx, lam, fn, refused, "A", "route53", server)
    assert none["rcode"] == 3 and none["answers"] == [], (
        f"the refused alias name: rcode {none['rcode']!r}, {len(none['answers'])} answer(s)")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
