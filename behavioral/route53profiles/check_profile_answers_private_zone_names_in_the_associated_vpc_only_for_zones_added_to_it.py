"""profile-answers-private-zone-names-in-the-associated-vpc-only-for-zones-added-to-it."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import secrets
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "profile-answers-private-zone-names-in-the-associated-vpc-only-for-zones-added-to-it"
GROUP = "dns-resolution"
SERVICES = ["route53profiles"]

# The relay runs inside the VPC under test and only forwards one query over TCP port 53 to the
# server it is given; it never asserts and never raises, so the check grades the DNS message.
_RELAY_SRC = '''\
import base64
import socket


def _read_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("closed after %d of %d bytes" % (len(data), n))
        data += chunk
    return data


def handler(event, context):
    try:
        msg = base64.b64decode(event["query"])
        with socket.create_connection((event["server"], 53), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(len(msg).to_bytes(2, "big") + msg)
            size = int.from_bytes(_read_exact(sock, 2), "big")
            return {"reply": base64.b64encode(_read_exact(sock, size)).decode()}
    except Exception as exc:
        return {"error": type(exc).__name__ + ": " + str(exc)}
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
# The three network-interface actions are all a function in a VPC needs; with no logging
# permission the function writes no log group.
_ENI_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow",
                   "Action": ["ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces",
                              "ec2:DeleteNetworkInterface"],
                   "Resource": "*"}],
}
_RCODE_NOERROR, _RCODE_NXDOMAIN = 0, 3
_TTL = 60
_PRE_VALUE, _POST_VALUE, _OTHER_VALUE = "10.20.30.41", "10.20.30.42", "10.20.30.43"


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, ready, what, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last value {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
    """Delete the function's log group until consecutive reads find it absent."""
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
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _delete_role(iam, name):
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _deploy_relay(ctx, subnet_ids, group_id):
    """A relay function attached to the given subnets; returns (lambda client, function name)."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    role_name = ctx.unique_name("sim2real-r53p-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role_name))
    iam.put_role_policy(RoleName=role_name, PolicyName="eni-only",
                        PolicyDocument=json.dumps(_ENI_POLICY))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _RELAY_SRC)
    fn = ctx.unique_name("sim2real-r53p-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, Timeout=30, MemorySize=128,
                VpcConfig={"SubnetIds": subnet_ids, "SecurityGroupIds": [group_id]},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(3 * (attempt + 1))  # a new role is not yet assumable by Lambda
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    return lam, fn


def _create_vpc(ctx, ec2):
    """A VPC of the check's own that only homes the private zones; it has no subnet."""
    vpc_id = ec2.create_vpc(
        CidrBlock="10.91.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-r53p-vpc-")},
            {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    # Route 53 associates a private zone only with a VPC that has both DNS attributes on.
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    return vpc_id


def _drop_zone(r53, zone_id):
    sets = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        sets.extend(s for s in page["ResourceRecordSets"] if s["Type"] not in ("NS", "SOA"))
    if sets:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": s} for s in sets]},
        )
    r53.delete_hosted_zone(Id=zone_id)


def _private_zone(ctx, r53, vpc_id, label):
    """A private zone attached to ``vpc_id`` only; returns (bare zone id, apex name)."""
    apex = f"{ctx.unique_name('sim2real-' + label)}.example.test.".lower()
    zone_id = r53.create_hosted_zone(
        Name=apex, CallerReference=ctx.unique_name("ref-"),
        HostedZoneConfig={"PrivateZone": True},
        VPC={"VPCRegion": ctx.region, "VPCId": vpc_id},
    )["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda: _drop_zone(r53, zone_id), "NoSuchHostedZone"))
    r53.change_tags_for_resource(
        ResourceType="hostedzone", ResourceId=zone_id,
        AddTags=[{"Key": "sim2real", "Value": CHECK}],
    )
    return zone_id, apex


def _publish(r53, zone_id, records):
    """UPSERT each (name, address) A record and wait until the change is INSYNC."""
    change_id = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "UPSERT", "ResourceRecordSet": {
            "Name": name, "Type": "A", "TTL": _TTL, "ResourceRecords": [{"Value": address}]}}
            for name, address in records]},
    )["ChangeInfo"]["Id"]
    _poll(lambda: r53.get_change(Id=change_id)["ChangeInfo"]["Status"],
          lambda status: status == "INSYNC", "the record change reaching INSYNC", 180.0)


def _create_profile(ctx, r53p):
    name = ctx.unique_name("sim2real-r53p-profile-")
    profile_id = r53p.create_profile(
        Name=name, ClientToken=ctx.unique_name("sim2real-r53p-token-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Profile"]["Id"]
    ctx.on_cleanup(lambda: _delete_profile(r53p, profile_id))
    return profile_id


def _gone(read):
    """True once ``read()`` reports the resource as not found."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _retry_conflict(call, budget_s=300.0):
    """Run ``call`` and return False if the resource is gone; retry while it is still busy."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            call()
            return True
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return False
            if code != "ConflictException" or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _delete_profile(r53p, profile_id):
    if _retry_conflict(lambda: r53p.delete_profile(ProfileId=profile_id)):
        _poll(lambda: _gone(lambda: r53p.get_profile(ProfileId=profile_id)), bool,
              "the Profile to be deleted", 120.0)


def _disassociate_zone(r53p, profile_id, zone_arn, assoc_id):
    if _retry_conflict(lambda: r53p.disassociate_resource_from_profile(
            ProfileId=profile_id, ResourceArn=zone_arn)):
        _poll(lambda: _gone(lambda: r53p.get_profile_resource_association(
            ProfileResourceAssociationId=assoc_id)), bool,
            "the zone's Profile association to be removed", 600.0)


def _disassociate_vpc(r53p, profile_id, vpc_id, assoc_id):
    if _retry_conflict(lambda: r53p.disassociate_profile(ProfileId=profile_id, ResourceId=vpc_id)):
        _poll(lambda: _gone(lambda: r53p.get_profile_association(
            ProfileAssociationId=assoc_id)), bool,
            "the VPC's Profile association to be removed", 600.0)


def _settle(read, what, budget_s):
    status = _poll(read, lambda s: s in ("COMPLETE", "FAILED"), what, budget_s)
    assert status == "COMPLETE", f"{what} ended as {status!r}, not 'COMPLETE'"


def _name_at(msg, pos):
    """A possibly compressed name at ``pos``: (lower-case name with trailing dot, next offset)."""
    labels, resume = [], None
    for _ in range(64):
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            resume = pos + 2 if resume is None else resume
            pos = ((size & 0x3F) << 8) | msg[pos + 1]
        elif size == 0:
            return ".".join(labels).lower() + ".", pos + 1 if resume is None else resume
        else:
            labels.append(msg[pos + 1:pos + 1 + size].decode("ascii"))
            pos += 1 + size
    raise AssertionError("a DNS name in the reply never terminates")


def _ask(ctx, lam, fn, resolver, name):
    """One recursive A query for ``name`` sent from inside the VPC to its Resolver."""
    question = b"".join(bytes([len(x)]) + x.encode("ascii")
                        for x in name.rstrip(".").split(".")) + b"\0"
    qid = secrets.randbits(16)
    query = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + question + struct.pack(">HH", 1, 1)
    reply = None
    try:
        resp = lam.invoke(
            FunctionName=fn,
            Payload=json.dumps({"server": resolver,
                                "query": base64.b64encode(query).decode()}).encode())
        body = json.loads(resp["Payload"].read())
        assert "FunctionError" not in resp, f"the relay function failed: {body!r}"
        assert "reply" in body, f"the relay could not complete the query for {name}: {body!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="vpc", service="route53")
    rid, flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", reply[:12])
    assert rid == qid, f"the reply carries id {rid}, not the {qid} that was sent"
    pos = 12
    for _ in range(qdcount):
        pos = _name_at(reply, pos)[1] + 4
    answers = []
    for _ in range(ancount):
        owner, pos = _name_at(reply, pos)
        rtype, _klass, ttl, size = struct.unpack(">HHIH", reply[pos:pos + 10])
        pos += 10
        value = ".".join(str(b) for b in reply[pos:pos + size]) if rtype == 1 else None
        answers.append({"owner": owner, "type": rtype, "ttl": ttl, "value": value})
        pos += size
    return {"rcode": flags & 15, "answers": answers}


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A VPC's Resolver refuses a private zone's name until a Profile carrying that zone is
    associated with the VPC, then answers it, while a private zone left out of the Profile stays
    refused with NXDOMAIN.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/profiles.html
    """
    r53 = ctx.client("route53")
    r53p = ctx.client("route53profiles")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    resolver = str(ipaddress.ip_network(net.cidr).network_address + 2)

    home_vpc = _create_vpc(ctx, ec2)
    shared_zone, shared_apex = _private_zone(ctx, r53, home_vpc, "pzs")
    other_zone, other_apex = _private_zone(ctx, r53, home_vpc, "pzn")
    before_name, after_name = f"before.{shared_apex}", f"after.{shared_apex}"
    other_name = f"host.{other_apex}"
    _publish(r53, shared_zone, [(before_name, _PRE_VALUE), (after_name, _POST_VALUE)])
    _publish(r53, other_zone, [(other_name, _OTHER_VALUE)])

    for zone_id in (shared_zone, other_zone):
        attached = [v["VPCId"] for v in r53.get_hosted_zone(Id=zone_id).get("VPCs", [])]
        assert attached == [home_vpc], (
            f"zone {zone_id} must be attached to its home VPC only, so no answer in the "
            f"shared network can come from a direct association: {attached!r}"
        )

    profile_id = _create_profile(ctx, r53p)
    lam, fn = _deploy_relay(ctx, net.subnet_ids[:2], net.security_group_id)

    before = _ask(ctx, lam, fn, resolver, before_name)
    assert (before["rcode"], before["answers"]) == (_RCODE_NXDOMAIN, []), (
        f"before the Profile is associated the VPC's Resolver must answer NXDOMAIN with no "
        f"records for {before_name}, got {before!r}"
    )

    zone_arn = f"arn:{r53.meta.partition}:route53:::hostedzone/{shared_zone}"
    zone_assoc = r53p.associate_resource_to_profile(
        ProfileId=profile_id, ResourceArn=zone_arn,
        Name=ctx.unique_name("sim2real-r53p-zone-"),
    )["ProfileResourceAssociation"]
    zone_assoc_id = zone_assoc["Id"]
    ctx.on_cleanup(lambda: _disassociate_zone(r53p, profile_id, zone_arn, zone_assoc_id))
    _settle(lambda: r53p.get_profile_resource_association(
        ProfileResourceAssociationId=zone_assoc_id)["ProfileResourceAssociation"]["Status"],
        "the zone's Profile association", 300.0)

    vpc_assoc = r53p.associate_profile(
        ProfileId=profile_id, ResourceId=net.vpc_id,
        Name=ctx.unique_name("sim2real-r53p-vpc-"),
    )["ProfileAssociation"]
    vpc_assoc_id = vpc_assoc["Id"]
    ctx.on_cleanup(lambda: _disassociate_vpc(r53p, profile_id, net.vpc_id, vpc_assoc_id))
    _settle(lambda: r53p.get_profile_association(
        ProfileAssociationId=vpc_assoc_id)["ProfileAssociation"]["Status"],
        "the VPC's Profile association", 600.0)

    shared_arns = [a["ResourceArn"] for page in r53p.get_paginator(
        "list_profile_resource_associations").paginate(ProfileId=profile_id)
        for a in page["ProfileResourceAssociations"]]
    assert shared_arns == [zone_arn], (
        f"the Profile must carry exactly the zone that was added to it: {shared_arns!r}"
    )

    after = _poll(lambda: _ask(ctx, lam, fn, resolver, after_name),
                  lambda a: a["rcode"] == _RCODE_NOERROR and a["answers"],
                  f"the VPC's Resolver answering {after_name}", 300.0)
    assert [(a["owner"], a["type"], a["value"]) for a in after["answers"]] == [
        (after_name, 1, _POST_VALUE)], (
        f"the VPC's Resolver must answer the shared zone's name with its one A record, "
        f"got {after!r}"
    )
    assert 0 < after["answers"][0]["ttl"] <= _TTL, (
        f"the answer's TTL must not exceed the record's {_TTL}: {after!r}"
    )

    other = _ask(ctx, lam, fn, resolver, other_name)
    assert (other["rcode"], other["answers"]) == (_RCODE_NXDOMAIN, []), (
        f"a private zone that was not added to the Profile must stay NXDOMAIN with no records "
        f"for {other_name} in the VPC the Profile serves, got {other!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
