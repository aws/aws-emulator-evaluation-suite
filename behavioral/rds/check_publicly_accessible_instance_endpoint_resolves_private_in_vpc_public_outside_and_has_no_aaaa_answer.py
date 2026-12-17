"""publicly-accessible-instance-endpoint-resolves-private-in-vpc-public-outside-and-has-no-aaaa-answer."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import re
import secrets
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publicly-accessible-instance-endpoint-resolves-private-in-vpc-public-outside-and-has-no-aaaa-answer"
GROUP = "public-endpoint-dns"
SERVICES = ["rds"]

# Runs in the function: sends one DNS message over TCP to the server it is handed, or to the
# first nameserver of its own resolv.conf, and returns the reply bytes or the failure text.
_RELAY_SOURCE = '''
import base64
import socket


def _own_nameserver():
    with open("/etc/resolv.conf") as conf:
        for line in conf:
            words = line.split()
            if len(words) >= 2 and words[0] == "nameserver":
                return words[1]
    return None


def _recv_all(conn, size):
    got = b""
    while len(got) < size:
        chunk = conn.recv(size - len(got))
        if not chunk:
            raise EOFError("stream ended after %d of %d bytes" % (len(got), size))
        got += chunk
    return got


def handler(event, context):
    server = event.get("server") or _own_nameserver()
    if not server:
        return {"failure": "no nameserver to ask"}
    try:
        wire = base64.b64decode(event["dns"])
        with socket.create_connection((server, 53), timeout=8) as conn:
            conn.settimeout(8)
            conn.sendall(len(wire).to_bytes(2, "big") + wire)
            length = int.from_bytes(_recv_all(conn, 2), "big")
            return {"reply": base64.b64encode(_recv_all(conn, length)).decode()}
    except Exception as exc:
        return {"failure": "%s: %s" % (type(exc).__name__, exc)}
'''

_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
)
_VPC_ACCESS = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
_LABEL = "rds-public-endpoint-dns"
_RR_A, _RR_CNAME, _RR_AAAA = 1, 5, 28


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0, budget_s: float = 180.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes; {absent} clean reads")
            time.sleep(interval_s)


def _await(ctx, probe, accept, *, what: str, cap_s: float, first_pause: float = 2.0, max_pause: float = 20.0):
    """Read ``probe()`` until ``accept`` holds, backing off; raise naming the last value at the deadline."""
    left = ctx.time_left()
    budget_s = cap_s if left is None else max(30.0, min(cap_s, left - 120.0))
    deadline = time.monotonic() + budget_s
    pause = first_pause
    while True:
        value = probe()
        if accept(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.6, max_pause)


def _encode(name: str, rrtype: int) -> bytes:
    """A one-question recursive query for ``name`` and ``rrtype``, class IN."""
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.rstrip(".").split("."))
    return struct.pack(">HHHHHH", secrets.randbelow(0xFFFF), 0x0100, 1, 0, 0, 0) + qname + b"\x00" + struct.pack(
        ">HH", rrtype, 1
    )


def _skip_name(msg: bytes, pos: int) -> int:
    while True:
        size = msg[pos]
        if size == 0:
            return pos + 1
        if size & 0xC0 == 0xC0:
            return pos + 2
        pos += size + 1


def _decode(msg: bytes) -> dict:
    """RCODE, the AA bit and the answer section as ``(type, rdata)`` pairs; A rdata as dotted text."""
    _qid, flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    pos = 12
    for _ in range(qdcount):
        pos = _skip_name(msg, pos) + 4
    answers = []
    for _ in range(ancount):
        pos = _skip_name(msg, pos)
        rrtype, _rrclass, _ttl, rdlength = struct.unpack(">HHIH", msg[pos : pos + 10])
        pos += 10
        rdata = msg[pos : pos + rdlength]
        answers.append((rrtype, str(ipaddress.IPv4Address(rdata)) if rrtype == _RR_A else rdata))
        pos += rdlength
    return {"rcode": flags & 0x000F, "aa": bool(flags & 0x0400), "answers": answers}


def _addresses(decoded: dict) -> list[str]:
    return sorted(rdata for rrtype, rdata in decoded["answers"] if rrtype == _RR_A)


def _ask(ctx, lam, function: str, name: str, rrtype: int, *, server: str | None, vantage: str) -> dict:
    """Send one query through ``function`` and log it; the decoded reply."""
    query = _encode(name, rrtype)
    reply = None
    try:
        payload = {"dns": base64.b64encode(query).decode()}
        if server:
            payload["server"] = server
        out = lam.invoke(FunctionName=function, Payload=json.dumps(payload).encode())
        body = json.loads(out["Payload"].read())
        assert not out.get("FunctionError"), f"the relay function raised: {body!r}"
        assert "reply" in body, f"no DNS reply reached the relay: {body.get('failure')!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage=vantage, service="rds")
    return _decode(reply)


def _relay_role(ctx, iam) -> str:
    """A role Lambda may assume, holding the VPC access service-role policy; returns its ARN."""
    role = ctx.unique_name("sim2real-rdspubdns-")
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST, Tags=[{"Key": "sim2real", "Value": _LABEL}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", arn), f"role ARN {arn!r}"
    iam.attach_role_policy(RoleName=role, PolicyArn=_VPC_ACCESS)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_VPC_ACCESS), "NoSuchEntity"))
    return arn


def _relay(ctx, lam, function: str, role_arn: str, vpc_config: dict | None) -> str:
    """Function ``function`` running the relay, inside the VPC when ``vpc_config`` is given."""
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("relay.py", _RELAY_SOURCE)
    params = {
        "FunctionName": function,
        "Runtime": "python3.13",
        "Handler": "relay.handler",
        "Role": role_arn,
        "Code": {"ZipFile": archive.getvalue()},
        "Timeout": 30,
        "Tags": {"sim2real": _LABEL},
    }
    if vpc_config:
        params["VpcConfig"] = vpc_config
    for attempt in range(8):
        try:
            lam.create_function(**params)
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    ctx.on_cleanup(
        _teardown(lambda fn=function: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )
    state = _await(
        ctx,
        lambda: lam.get_function_configuration(FunctionName=function)["State"],
        lambda s: s in ("Active", "Failed"),
        what=f"function {function} leaving Pending",
        cap_s=600,
    )
    assert state == "Active", f"relay function ended in state {state!r}, expected 'Active'"
    return function


def _retry_on_dependency(undo, not_found: str, *, attempts: int = 10) -> None:
    """Delete, waiting with backoff while a dependent network interface still holds the resource."""
    for attempt in range(attempts):
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code not in ("DependencyViolation", "InvalidDBSubnetGroupStateFault") or attempt == attempts - 1:
                raise
            time.sleep(min(5 * 2**attempt, 60))


def _instance_status(rds, ident: str):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _drop_instance(ctx, rds, ident: str) -> None:
    """Delete with no final snapshot and wait until DescribeDBInstances no longer finds it."""
    try:
        rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True, DeleteAutomatedBackups=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    _await(
        ctx,
        lambda: _instance_status(rds, ident),
        lambda inst: inst is None,
        what=f"instance {ident} deleted",
        cap_s=1500,
        first_pause=10.0,
        max_pause=30.0,
    )


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "depends:aws-managed-policy:AWSLambdaVPCAccessExecutionRole",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A publicly accessible instance's endpoint name answers an A query with its interface's private
    address from the VPC resolver and its public address from outside the VPC; an AAAA query gets none.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBInstance.html
    """
    rds, ec2 = ctx.client("rds"), ctx.client("ec2")
    lam, logs, iam = ctx.client("lambda"), ctx.client("logs"), ctx.client("iam")
    net = ctx.network()
    marks = [{"Key": "sim2real", "Value": _LABEL}]
    relays = (ctx.unique_name("sim2real-rdspubdns-"), ctx.unique_name("sim2real-rdspubdns-"))
    # Reaped last, after the instance delete, so a log stream flushed after the function's delete
    # has landed before the reap reads.
    ctx.on_cleanup(lambda name=relays[0]: _reap_log_group(logs, f"/aws/lambda/{name}"))
    ctx.on_cleanup(lambda name=relays[1]: _reap_log_group(logs, f"/aws/lambda/{name}"))

    # The instance's own group has no inbound rule, so its port admits no one.
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-rdspubdns-"),
        Description="sim2real public endpoint name, no inbound rules",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marks}],
    )["GroupId"]
    ctx.on_cleanup(
        lambda gid=group_id: _retry_on_dependency(
            lambda: ec2.delete_security_group(GroupId=gid), "InvalidGroup.NotFound"
        )
    )
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group_id), f"security group id {group_id!r}"
    subnet_group = ctx.unique_name("sim2real-rdspubdns-").lower()
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group,
        DBSubnetGroupDescription="sim2real public endpoint name",
        SubnetIds=net.subnet_ids,
        Tags=marks,
    )
    ctx.on_cleanup(
        lambda sg=subnet_group: _retry_on_dependency(
            lambda: rds.delete_db_subnet_group(DBSubnetGroupName=sg), "DBSubnetGroupNotFoundFault"
        )
    )
    ident = ctx.unique_name("sim2real-rdspubdns-").lower()
    rds.create_db_instance(
        DBInstanceIdentifier=ident,
        Engine="postgres",
        DBInstanceClass="db.t4g.micro",
        AllocatedStorage=20,
        StorageType="gp2",
        MasterUsername="probeadmin",
        MasterUserPassword="Pw" + secrets.token_hex(16),
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[group_id],
        BackupRetentionPeriod=0,
        MultiAZ=False,
        PubliclyAccessible=True,  # public-exposure-subject: the public DNS answer is what is asserted; no inbound rule
        DeletionProtection=False,
        Tags=marks,
    )
    ctx.on_cleanup(lambda i=ident: _drop_instance(ctx, rds, i))

    role_arn = _relay_role(ctx, iam)
    outside = _relay(ctx, lam, relays[0], role_arn, None)
    inside = _relay(
        ctx,
        lam,
        relays[1],
        role_arn,
        {"SubnetIds": net.subnet_ids[:2], "SecurityGroupIds": [net.security_group_id]},
    )

    inst = _await(
        ctx,
        lambda: _instance_status(rds, ident),
        lambda i: i is not None and i["DBInstanceStatus"] in ("available", "failed"),
        what=f"instance {ident} available",
        cap_s=1500,
        first_pause=10.0,
        max_pause=30.0,
    )
    assert inst["DBInstanceStatus"] == "available", f"instance status {inst['DBInstanceStatus']!r}, expected 'available'"
    assert inst["PubliclyAccessible"] is True, f"PubliclyAccessible read back {inst['PubliclyAccessible']!r}"
    host = inst["Endpoint"]["Address"].rstrip(".").lower()
    assert host.startswith(f"{ident}."), f"endpoint name {host!r} does not begin with the identifier label"

    nics = ec2.describe_network_interfaces(Filters=[{"Name": "group-id", "Values": [group_id]}])["NetworkInterfaces"]
    assert len(nics) == 1, f"expected one network interface in the instance's group, found {len(nics)}"
    private_ip = nics[0]["PrivateIpAddress"]
    public_ip = (nics[0].get("Association") or {}).get("PublicIp")
    assert public_ip, f"the instance's interface carries no public address: {nics[0].get('Association')!r}"
    vpc_cidr = ipaddress.ip_network(net.cidr)
    assert ipaddress.ip_address(private_ip) in vpc_cidr, f"private address {private_ip!r} is outside {net.cidr}"
    assert ipaddress.ip_address(public_ip) not in vpc_cidr, f"public address {public_ip!r} lies inside {net.cidr}"
    vpc_resolver = str(vpc_cidr.network_address + 2)

    seen_inside = _await(
        ctx,
        lambda: _ask(ctx, lam, inside, host, _RR_A, server=vpc_resolver, vantage="vpc"),
        lambda d: d["rcode"] == 0 and _addresses(d) == [private_ip],
        what="the interface's private address from the VPC resolver",
        cap_s=180,
        first_pause=2.0,
        max_pause=15.0,
    )
    assert _addresses(seen_inside) == [private_ip], (
        f"the VPC resolver answered {len(_addresses(seen_inside))} address(es), not the interface's private one: "
        f"in-VPC={[ipaddress.ip_address(a) in vpc_cidr for a in _addresses(seen_inside)]!r}"
    )

    seen_outside = _await(
        ctx,
        lambda: _ask(ctx, lam, outside, host, _RR_A, server=None, vantage="function"),
        lambda d: d["rcode"] == 0 and _addresses(d) == [public_ip],
        what="the interface's public address from outside the VPC",
        cap_s=180,
        first_pause=2.0,
        max_pause=15.0,
    )
    outside_addrs = _addresses(seen_outside)
    assert outside_addrs == [public_ip], (
        f"outside the VPC the name answered {len(outside_addrs)} address(es), not the interface's public one: "
        f"public-match={[a == public_ip for a in outside_addrs]!r} private-match={[a == private_ip for a in outside_addrs]!r}"
    )

    ipv6 = _ask(ctx, lam, outside, host, _RR_AAAA, server=None, vantage="function")
    assert ipv6["rcode"] == 0, f"AAAA query RCODE {ipv6['rcode']!r}, expected 0 (NOERROR)"
    aaaa = [r for r, _ in ipv6["answers"] if r == _RR_AAAA]
    assert aaaa == [], f"an IPv4 instance's name answered {len(aaaa)} AAAA record(s), expected none"
    other = sorted({r for r, _ in ipv6["answers"]} - {_RR_CNAME})
    assert other == [], f"the AAAA answer section holds record types {other!r} beside CNAME"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
