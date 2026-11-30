"""rds-private-instance-endpoint-resolves-to-an-address-in-its-own-subnets."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import secrets
import socket
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

SERVICES = ["rds"]

# A function outside any VPC relays one UDP query to its own resolver, so the runner needs no
# outbound port 53. It decides nothing: every outcome is a return value.
_RELAY_SRC = '''
import base64
import socket


def _resolver():
    with open("/etc/resolv.conf") as handle:
        for line in handle:
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                return parts[1]
    return None


def handler(event, context):
    try:
        server = _resolver()
        if server is None:
            return {"error": "no nameserver in resolv.conf"}
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(5)
            sock.sendto(base64.b64decode(event["query"]), (server, 53))
            data, _addr = sock.recvfrom(4096)
        return {"reply": base64.b64encode(data).decode()}
    except Exception as exc:
        return {"error": type(exc).__name__ + ": " + str(exc)}
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_QUERY_ID = 0x4D31
_TYPE_A = 1
_TYPE_CNAME = 5
_BUSY_CODES = ("InvalidDBInstanceState", "InvalidDBSubnetGroupStateFault", "DependencyViolation")


def _teardown(undo, *not_found):
    """A cleanup that returns only on the resource's own not-found codes and raises the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
    """Delete the function's log group until several consecutive reads find it absent."""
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
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(interval_s)


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(ctx, read, done, *, cap_s, what, interval_s=2.0):
    budget = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up after {budget:.0f}s waiting for {what}; last={value!r}")
        time.sleep(interval_s)


def _delete_with_retry(undo, *not_found, attempts=10):
    """Delete once the holder is gone: a busy answer is retried with backoff, then raises."""
    for attempt in range(attempts):
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in not_found:
                return
            if code not in _BUSY_CODES or attempt == attempts - 1:
                raise
        time.sleep(min(5 * 2**attempt, 60))


def _encode_query(name, qtype):
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split("."))
    # Flags 0x0100: a plain query with recursion desired.
    return struct.pack(">HHHHHH", _QUERY_ID, 0x0100, 1, 0, 0, 0) + qname + b"\0" + struct.pack(">HH", qtype, 1)


def _read_name(msg, pos):
    labels, end, hops = [], None, 0
    while True:
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            end = pos + 2 if end is None else end
            pos = ((size & 0x3F) << 8) | msg[pos + 1]
            hops += 1
            assert hops < 20, "compression pointers loop"
            continue
        if size == 0:
            return ".".join(labels).lower(), (pos + 1 if end is None else end)
        labels.append(msg[pos + 1 : pos + 1 + size].decode("ascii"))
        pos += 1 + size


def _parse(msg):
    """The header fields and the answer records of a reply; A rdata is an address, CNAME a name."""
    qid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    pos = 12
    for _ in range(qd):
        _, pos = _read_name(msg, pos)
        pos += 4
    answers = []
    for _ in range(an):
        name, pos = _read_name(msg, pos)
        rtype, _cls, ttl, length = struct.unpack(">HHIH", msg[pos : pos + 10])
        pos += 10
        data = None
        if rtype == _TYPE_A:
            data = socket.inet_ntoa(msg[pos : pos + 4])
        elif rtype == _TYPE_CNAME:
            data = _read_name(msg, pos)[0]
        pos += length
        answers.append({"name": name, "type": rtype, "ttl": ttl, "data": data})
    return {
        "id": qid,
        "response": bool(flags & 0x8000),
        "truncated": bool(flags & 0x0200),
        "rcode": flags & 0xF,
        "answers": answers,
    }


def _vantage(ctx):
    """A function with a trust-only role and no VPC; returns the lambda client and its name."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-rdsdns-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": "rds-endpoint-dns"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-rdsdns-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _RELAY_SRC)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn,
                Runtime="python3.12",
                Handler="index.handler",
                Role=role_arn,
                Code={"ZipFile": package.getvalue()},
                Timeout=30,
                Tags={"sim2real": "rds-endpoint-dns"},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A role created moments ago may not be assumable yet.
            if (
                err["Code"] != "InvalidParameterValueException"
                or "cannot be assumed" not in err["Message"]
                or attempt == 9
            ):
                raise
            time.sleep(min(2 * 2**attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return lam, fn


def _ask(ctx, lam, fn, name):
    """Send one A query for ``name`` through the function's resolver and log it; None if unanswered."""
    query = _encode_query(name, _TYPE_A)
    reply = None
    try:
        resp = lam.invoke(
            FunctionName=fn,
            Payload=json.dumps({"query": base64.b64encode(query).decode()}).encode(),
        )
        body = json.loads(resp["Payload"].read())
        assert not resp.get("FunctionError"), f"the relay function failed to run: {body!r}"
        if "reply" in body:
            reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="function", service="rds")
    return None if reply is None else _parse(reply)


def _answered(parsed):
    return parsed is not None


def _database(ctx):
    """A private MySQL instance in the run's private subnets; returns its description once available
    and the CIDRs of its subnet group's subnets."""
    rds, ec2 = ctx.client("rds"), ctx.client("ec2")
    net = ctx.network()
    tags_ = [{"Key": "sim2real", "Value": "rds-endpoint-dns"}]

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-rdsdns-sg-"),
        Description="sim2real endpoint name check, no inbound rules",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tags_}],
    )["GroupId"]
    ctx.on_cleanup(
        lambda: _delete_with_retry(
            lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound"
        )
    )
    group = ctx.unique_name("sim2real-rdsdns-subnets-").lower()
    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real endpoint name check",
        SubnetIds=net.subnet_ids,
        Tags=tags_,
    )
    ctx.on_cleanup(
        lambda: _delete_with_retry(
            lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group), "DBSubnetGroupNotFoundFault"
        )
    )

    versions = rds.describe_db_engine_versions(Engine="mysql", DefaultOnly=True)["DBEngineVersions"]
    assert versions, "no default mysql engine version is offered"
    version = versions[0]["EngineVersion"]
    offered = {
        opt["DBInstanceClass"]
        for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
            Engine="mysql", EngineVersion=version
        )
        for opt in page["OrderableDBInstanceOptions"]
    }
    klass = next((c for c in ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small") if c in offered), None)
    assert klass, f"no small instance class is offered for mysql {version}: {sorted(offered)!r}"

    ident = ctx.unique_name("sim2real-rdsdns-").lower()
    rds.create_db_instance(
        DBInstanceIdentifier=ident,
        Engine="mysql",
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername="sim2real",
        MasterUserPassword="S2r" + secrets.token_urlsafe(18),
        DBSubnetGroupName=group,
        VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        DeletionProtection=False,
        Tags=tags_,
    )
    ctx.on_cleanup(lambda: _delete_instance(ctx, rds, ident))

    def read():
        try:
            return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBInstanceNotFound":
                return None
            raise

    inst = _poll(
        ctx,
        read,
        lambda i: i is not None and i["DBInstanceStatus"] == "available",
        cap_s=1800,
        what="the instance to become available",
        interval_s=20,
    )
    subnet_ids = [s["SubnetIdentifier"] for s in inst["DBSubnetGroup"]["Subnets"]]
    cidrs = [
        ipaddress.ip_network(s["CidrBlock"])
        for s in ec2.describe_subnets(SubnetIds=subnet_ids)["Subnets"]
    ]
    return inst, cidrs


def _delete_instance(ctx, rds, ident):
    """Delete without a final snapshot and wait until the instance is gone."""
    _delete_with_retry(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=ident, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        ),
        "DBInstanceNotFound",
    )

    def gone():
        try:
            return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]["DBInstanceStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBInstanceNotFound":
                return None
            raise

    _poll(ctx, gone, lambda status: status is None, cap_s=1800, what="the instance to be deleted", interval_s=20)


CHECK = "rds-private-instance-endpoint-resolves-to-an-address-in-its-own-subnets"
GROUP = "dns-data-plane"


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A DB instance created without public access publishes an endpoint name whose A query is
    answered with only private addresses, each inside one of the subnets of the instance's subnet group.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html
    """
    lam, fn = _vantage(ctx)
    inst, cidrs = _database(ctx)
    assert inst["PubliclyAccessible"] is False, f"the instance reports PubliclyAccessible={inst['PubliclyAccessible']!r}"
    host = inst["Endpoint"]["Address"].rstrip(".").lower()

    reply = _poll(
        ctx,
        lambda: _ask(ctx, lam, fn, host),
        lambda parsed: parsed is not None and parsed["rcode"] == 0 and any(a["type"] == _TYPE_A for a in parsed["answers"]),
        cap_s=180,
        what="the endpoint name to be answered with an address",
        interval_s=5.0,
    )
    assert reply["id"] == _QUERY_ID and reply["response"], f"the reply is not an answer to the query: {reply!r}"
    addresses = [ipaddress.ip_address(a["data"]) for a in reply["answers"] if a["type"] == _TYPE_A]
    assert addresses, f"the answer holds no address record: {reply!r}"
    public = [str(ip) for ip in addresses if not ip.is_private]
    assert not public, f"the endpoint of a non-public instance was answered with non-private addresses {public!r}"
    outside = [str(ip) for ip in addresses if not any(ip in cidr for cidr in cidrs)]
    assert not outside, (
        f"the answer holds {len(outside)} address(es) outside the subnet group's subnets "
        f"{[str(c) for c in cidrs]!r}: {outside!r}"
    )
    stray = {a["type"] for a in reply["answers"]} - {_TYPE_A, _TYPE_CNAME}
    assert not stray, f"the answer section holds unexpected record types {sorted(stray)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
