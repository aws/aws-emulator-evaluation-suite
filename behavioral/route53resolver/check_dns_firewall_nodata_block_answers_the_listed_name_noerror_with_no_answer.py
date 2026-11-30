"""dns-firewall-nodata-block-answers-the-listed-name-noerror-with-no-answer."""
from __future__ import annotations

import base64
import hashlib
import io
import ipaddress
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dns-firewall-nodata-block-answers-the-listed-name-noerror-with-no-answer"
GROUP = "firewall-data-plane"
SERVICES = ["route53resolver"]

_SCENARIO = "r53r-fw-nodata"
_KV = [{"Key": "sim2real", "Value": _SCENARIO}]
_BLOCKED_IP = "192.0.2.10"
_CONTROL_IP = "192.0.2.11"

# Sends each base64 DNS message over a fresh TCP connection to one server and returns the raw
# replies; it never interprets them and never raises.
_RELAY = r"""
import base64
import socket
import struct


def _read(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("connection closed after %d of %d bytes" % (len(buf), n))
        buf += chunk
    return buf


def handler(event, context):
    replies, errors = [], []
    for item in event["payloads"]:
        msg = base64.b64decode(item)
        try:
            with socket.create_connection((event["server"], 53), timeout=5) as sock:
                sock.sendall(struct.pack("!H", len(msg)) + msg)
                size = struct.unpack("!H", _read(sock, 2))[0]
                replies.append(base64.b64encode(_read(sock, size)).decode())
                errors.append(None)
        except Exception as exc:
            replies.append(None)
            errors.append("%s: %s" % (type(exc).__name__, exc))
    return {"replies": replies, "errors": errors}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
# Only what a function in a VPC needs for its network interface; with no Logs permission the
# function writes no log group.
_ENI_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow",
                   "Action": ["ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces",
                              "ec2:DeleteNetworkInterface", "ec2:AssignPrivateIpAddresses",
                              "ec2:UnassignPrivateIpAddresses"],
                   "Resource": "*"}],
}


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _code(exc):
    return exc.response.get("Error", {}).get("Code")


def _budget_s(ctx, wait_s):
    """``wait_s``, shortened to what is left of the check's own budget."""
    left = ctx.time_left()
    return wait_s if left is None else max(1.0, min(wait_s, left - 30.0))


def _poll(ctx, probe, done, *, budget_s, what):
    """Read ``probe()`` until ``done`` holds, at most ``budget_s`` seconds; return the last read."""
    deadline = time.monotonic() + _budget_s(ctx, wait_s=budget_s)
    while True:
        got = probe()
        if done(got):
            return got
        assert time.monotonic() < deadline, f"{what}; the last read was {got!r}"
        time.sleep(2)


# ---- DNS messages ------------------------------------------------------------------------------

_TYPE_A = 1
_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def _query(name, qid):
    """A recursive A query for ``name`` with id ``qid``."""
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split("."))
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack(
        "!HH", _TYPE_A, 1)


def _name_at(buf, off):
    """(dotted name, offset after it), following compression pointers."""
    labels, end, hops = [], None, 0
    while True:
        size = buf[off]
        if size & 0xC0 == 0xC0:
            if end is None:
                end = off + 2
            off = struct.unpack("!H", buf[off:off + 2])[0] & 0x3FFF
            hops += 1
            assert hops < 32, "a compression pointer loop in the DNS reply"
            continue
        off += 1
        if size == 0:
            break
        labels.append(buf[off:off + size].decode("ascii").lower())
        off += size
    return ".".join(labels) + ".", (off if end is None else end)


def _records(buf, off, count):
    out = []
    for _ in range(count):
        name, off = _name_at(buf, off)
        rtype, _rclass, ttl, size = struct.unpack("!HHIH", buf[off:off + 10])
        off += 10
        data = buf[off:off + size]
        value = str(ipaddress.IPv4Address(data)) if rtype == _TYPE_A and size == 4 else data.hex()
        out.append({"name": name, "type": rtype, "ttl": ttl, "value": value})
        off += size
    return out, off


def _parse(raw, qid):
    """The reply's header bits, question and sections."""
    rid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", raw[:12])
    off, question = 12, []
    for _ in range(qd):
        name, off = _name_at(raw, off)
        question.append((name, struct.unpack("!H", raw[off:off + 2])[0]))
        off += 4
    answers, off = _records(raw, off, an)
    authority, off = _records(raw, off, ns)
    return {"id_ok": rid == qid, "qr": bool(flags & 0x8000), "rcode": _RCODES.get(flags & 0xF, flags & 0xF),
            "question": question, "answers": answers, "authority": authority}


# ---- the vantage inside the VPC ----------------------------------------------------------------

def _zip(src):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", src)
    return buf.getvalue()


def _delete_role(iam, name):
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if _code(exc) != "NoSuchEntity":
            raise


def _delete_group(ec2, group_id):
    """Delete the security group, waiting out the network interface that still holds it."""
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            if _code(exc) == "InvalidGroup.NotFound":
                return
            if _code(exc) != "DependencyViolation" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))


def _interfaces(ec2, group_id):
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}])
    return [eni for page in pages for eni in page["NetworkInterfaces"]]


def _unwind(ctx, made):
    """Remove the association, then the function, and wait until Lambda releases its interface.

    Both outlast the teardown budget, so they run inside the check's own.
    """
    try:
        if "assoc" in made:
            _drop_association(ctx, ctx.client("route53resolver"), made["assoc"])
    finally:
        if "fn" in made:
            lam, ec2 = ctx.client("lambda"), ctx.client("ec2")
            _teardown(lambda: lam.delete_function(FunctionName=made["fn"]),
                      "ResourceNotFoundException")()
            deadline = time.monotonic() + _budget_s(ctx, wait_s=1500)
            while _interfaces(ec2, made["sg"]) and time.monotonic() < deadline:
                time.sleep(2)


def _vantage(ctx, made):
    """A function in the shared VPC whose only egress is TCP 53 to the VPC's own Resolver."""
    ec2, iam, lam = ctx.client("ec2"), ctx.client("iam"), ctx.client("lambda")
    net = ctx.network()
    resolver = str(ipaddress.ip_network(net.cidr).network_address + 2)

    role = ctx.unique_name("sim2real-r53r-fwnd-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=_KV)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role))
    iam.put_role_policy(RoleName=role, PolicyName="vpc-interface",
                        PolicyDocument=json.dumps(_ENI_POLICY))

    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-r53r-fwnd-"), VpcId=net.vpc_id,
        Description="sim2real DNS vantage, egress to the VPC resolver only",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _KV}])["GroupId"]
    made["sg"] = sg
    ctx.on_cleanup(lambda: _delete_group(ec2, sg))
    ec2.revoke_security_group_egress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    ec2.authorize_security_group_egress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 53, "ToPort": 53,
         "IpRanges": [{"CidrIp": f"{resolver}/32"}]}])

    fn = ctx.unique_name("sim2real-r53r-fwnd-")
    # A new role is not yet assumable by Lambda and no API reports when it is.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(_RELAY)}, Timeout=30, MemorySize=128,
                VpcConfig={"SubnetIds": net.subnet_ids[:1], "SecurityGroupIds": [sg]},
                Tags={"sim2real": _SCENARIO})
            break
        except ClientError as exc:
            if _code(exc) != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    made["fn"] = fn
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    cfg = _poll(ctx, lambda: lam.get_function_configuration(FunctionName=fn),
                lambda c: c["State"] != "Pending", budget_s=600,
                what="the function never left Pending")
    assert cfg["State"] == "Active", (
        f"the function settled in {cfg['State']!r}: {cfg.get('StateReasonCode')!r}")

    seq = iter(range(1, 60000))

    def ask(*names):
        """The parsed reply of the VPC Resolver to an A query for each name."""
        sent = [(next(seq), name) for name in names]
        msgs = [_query(name, qid) for qid, name in sent]
        replies = [None] * len(msgs)
        try:
            resp = lam.invoke(FunctionName=fn, Payload=json.dumps({
                "server": resolver,
                "payloads": [base64.b64encode(m).decode() for m in msgs]}).encode())
            body = json.loads(resp["Payload"].read())
            assert "FunctionError" not in resp, f"the DNS vantage failed: {body!r}"
            replies = [None if r is None else base64.b64decode(r) for r in body["replies"]]
        finally:
            for msg, reply in zip(msgs, replies):
                ctx.dns_exchange(msg, reply, vantage="vpc", service="route53resolver")
        assert all(r is not None for r in replies), (
            f"the VPC Resolver did not answer every query: {body['errors']!r}")
        return [_parse(raw, qid) for raw, (qid, _name) in zip(replies, sent)]

    return net.vpc_id, ask


# ---- the zone and the firewall -----------------------------------------------------------------

def _delete_zone(r53, zone_id, apex):
    """Remove every record but the apex NS and SOA, then the zone."""
    try:
        pages = r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        changes = []
        for page in pages:
            for rr in page["ResourceRecordSets"]:
                if not (rr["Name"] == apex and rr["Type"] in ("NS", "SOA")):
                    changes.append({"Action": "DELETE", "ResourceRecordSet": rr})
        if changes:
            r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": changes})
        r53.delete_hosted_zone(Id=zone_id)
    except ClientError as exc:
        if _code(exc) != "NoSuchHostedZone":
            raise


def _private_zone(ctx, vpc_id, records):
    """A private zone on the VPC holding one A record per (label, address); return the names."""
    r53 = ctx.client("route53")
    zone = f"{ctx.unique_name('sim2real-fwnd-')}.example."
    zone_id = r53.create_hosted_zone(
        Name=zone, CallerReference=ctx.unique_name("sim2real-"),
        HostedZoneConfig={"Comment": "sim2real DNS Firewall block response", "PrivateZone": True},
        VPC={"VPCRegion": ctx.region, "VPCId": vpc_id})["HostedZone"]["Id"]
    ctx.on_cleanup(lambda: _delete_zone(r53, zone_id, zone))
    names = [f"{label}.{zone}" for label, _ip in records]
    change = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
        {"Action": "CREATE", "ResourceRecordSet": {
            "Name": name, "Type": "A", "TTL": 1, "ResourceRecords": [{"Value": ip}]}}
        for name, (_label, ip) in zip(names, records)]})["ChangeInfo"]["Id"]
    _poll(ctx, lambda: r53.get_change(Id=change)["ChangeInfo"]["Status"],
          lambda st: st == "INSYNC", budget_s=180, what="the record change never reached INSYNC")
    return names


def _drop_association(ctx, r53, assoc_id):
    """Disassociate the rule group and wait until the association is gone."""
    try:
        r53.disassociate_firewall_rule_group(FirewallRuleGroupAssociationId=assoc_id)
    except ClientError as exc:
        if _code(exc) != "ResourceNotFoundException":
            raise

    def present():
        try:
            r53.get_firewall_rule_group_association(FirewallRuleGroupAssociationId=assoc_id)
            return True
        except ClientError as exc:
            if _code(exc) == "ResourceNotFoundException":
                return False
            raise

    _poll(ctx, present, lambda p: not p, budget_s=300,
          what="the firewall rule group association was never removed")


def _block(ctx, made, vpc_id, name, response):
    """A rule group blocking ``name`` with ``response``, associated with the VPC; the drop."""
    r53 = ctx.client("route53resolver")
    dl = r53.create_firewall_domain_list(
        CreatorRequestId=ctx.unique_name("sim2real-"), Name=ctx.unique_name("sim2real-fwnd-"),
        Tags=_KV)["FirewallDomainList"]["Id"]
    ctx.on_cleanup(_teardown(lambda: r53.delete_firewall_domain_list(FirewallDomainListId=dl),
                             "ResourceNotFoundException"))
    r53.update_firewall_domains(FirewallDomainListId=dl, Operation="ADD",
                                Domains=[name.rstrip(".")])
    grp = r53.create_firewall_rule_group(
        CreatorRequestId=ctx.unique_name("sim2real-"), Name=ctx.unique_name("sim2real-fwnd-"),
        Tags=_KV)["FirewallRuleGroup"]["Id"]
    ctx.on_cleanup(_teardown(lambda: r53.delete_firewall_rule_group(FirewallRuleGroupId=grp),
                             "ResourceNotFoundException"))
    r53.create_firewall_rule(
        CreatorRequestId=ctx.unique_name("sim2real-"), FirewallRuleGroupId=grp,
        FirewallDomainListId=dl, Priority=100, Action="BLOCK", BlockResponse=response,
        Name=ctx.unique_name("sim2real-fwnd-"))
    ctx.on_cleanup(_teardown(lambda: r53.delete_firewall_rule(
        FirewallRuleGroupId=grp, FirewallDomainListId=dl), "ResourceNotFoundException"))

    # Association priorities are unique per VPC and other rule groups may share this one, so
    # a taken priority moves to another.
    seed = int(hashlib.sha256(grp.encode()).hexdigest(), 16)
    for attempt in range(5):
        try:
            assoc = r53.associate_firewall_rule_group(
                CreatorRequestId=ctx.unique_name("sim2real-"), FirewallRuleGroupId=grp,
                VpcId=vpc_id, Priority=200 + (seed + attempt * 7919) % 9000,
                Name=ctx.unique_name("sim2real-fwnd-"),
                Tags=_KV)["FirewallRuleGroupAssociation"]["Id"]
            break
        except ClientError as exc:
            if _code(exc) != "ConflictException" or attempt == 4:
                raise
    made["assoc"] = assoc
    ctx.on_cleanup(lambda: _drop_association(ctx, r53, assoc))
    status = _poll(ctx, lambda: r53.get_firewall_rule_group_association(
        FirewallRuleGroupAssociationId=assoc)["FirewallRuleGroupAssociation"]["Status"],
        lambda s: s != "UPDATING", budget_s=300, what="the association never left UPDATING")
    assert status == "COMPLETE", f"the association settled in {status!r}, expected 'COMPLETE'"
    return lambda: _drop_association(ctx, r53, assoc)


def _addresses(reply):
    return sorted(a["value"] for a in reply["answers"] if a["type"] == _TYPE_A)


def _claim(ctx, made):
    vpc_id, ask = _vantage(ctx, made)
    blocked, control = _private_zone(ctx, vpc_id, [("blocked", _BLOCKED_IP),
                                                   ("open", _CONTROL_IP)])

    before = _poll(ctx, lambda: ask(blocked, control),
                   lambda got: all(r["rcode"] == "NOERROR" and r["answers"] for r in got),
                   budget_s=180, what="the private zone's names never resolved inside the VPC")
    assert _addresses(before[0]) == [_BLOCKED_IP], (
        f"before any rule, the name to block answered {_addresses(before[0])!r}")
    assert _addresses(before[1]) == [_CONTROL_IP], (
        f"before any rule, the control name answered {_addresses(before[1])!r}")

    drop = _block(ctx, made, vpc_id, blocked, "NODATA")

    after = _poll(ctx, lambda: ask(blocked, control),
                  lambda got: not got[0]["answers"], budget_s=240,
                  what="the BLOCK rule never removed the answer for the listed name")
    hit, other = after
    assert hit["id_ok"] and hit["qr"], f"the blocked reply is not a response to the query: {hit!r}"
    assert hit["question"] == [(blocked.lower(), _TYPE_A)], (
        f"the blocked reply carries the question {hit['question']!r}")
    assert hit["rcode"] == "NOERROR", (
        f"the NODATA block answered {hit['rcode']!r}, expected NOERROR for a name that exists")
    assert hit["answers"] == [], f"the NODATA block still carried answers: {hit['answers']!r}"
    assert other["rcode"] == "NOERROR" and _addresses(other) == [_CONTROL_IP], (
        f"the unlisted name in the same zone answered {other['rcode']!r} "
        f"{_addresses(other)!r}, expected NOERROR with its own address")

    drop()
    restored = _poll(ctx, lambda: ask(blocked), lambda got: got[0]["rcode"] == "NOERROR",
                     budget_s=240, what="removing the association never restored the listed name")
    assert _addresses(restored[0]) == [_BLOCKED_IP], (
        f"once unblocked, the listed name answered {_addresses(restored[0])!r}")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A BLOCK rule with the NODATA response makes the VPC Resolver answer a listed name NOERROR
    with an empty answer section, while an unlisted name in the same zone still resolves.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-rule-actions.html
    """
    made = {}
    try:
        _claim(ctx, made)
    finally:
        _unwind(ctx, made)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
