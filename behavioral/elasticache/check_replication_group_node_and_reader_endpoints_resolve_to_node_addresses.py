"""replication-group-node-and-reader-endpoints-resolve-to-node-addresses."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

SERVICES = ["elasticache"]

_NODE_TYPE = "cache.t3.micro"
_VPC_ACCESS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
_RG_READY_S = 1500
_RG_GONE_S = 1500
_TYPE_A = 1
_TYPE_CNAME = 5

# The function lives inside the VPC so the query reaches the VPC resolver; it only relays bytes and
# returns every outcome as a value.
_RELAY_SRC = '''
import base64
import socket


def _read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("closed after %d of %d bytes" % (len(buf), n))
        buf += chunk
    return buf


def handler(event, context):
    try:
        msg = base64.b64decode(event["query"])
        with socket.create_connection((event["server"], 53), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(len(msg).to_bytes(2, "big") + msg)
            size = int.from_bytes(_read_exact(sock, 2), "big")
            body = _read_exact(sock, size)
        return {"reply": base64.b64encode(body).decode()}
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


def _code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _teardown(undo, *not_found):
    """Run a delete, returning only when the resource is already gone and raising anything else."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if _code(exc) in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(read, done, *, budget_s, what, first_s=2.0, max_s=20.0):
    """Read until ``done(value)``; sleeps back off from ``first_s`` to ``max_s`` between reads."""
    deadline = time.monotonic() + budget_s
    pause = first_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up after {budget_s:.0f}s waiting for {what}; last={value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, max_s)


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
    """Delete a log group until several consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if _code(exc) != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


# ---- DNS wire format ---------------------------------------------------------------------------


_sent = [0]


def _encode_query(name):
    _sent[0] += 1
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split("."))
    # Recursion desired: the VPC resolver is a recursive one.
    head = struct.pack(">HHHHHH", 0x4C00 + _sent[0], 0x0100, 1, 0, 0, 0)
    return head + qname + b"\0" + struct.pack(">HH", _TYPE_A, 1)


def _read_name(msg, pos):
    labels, end, hops = [], None, 0
    while True:
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            end = pos + 2 if end is None else end
            pos = ((size & 0x3F) << 8) | msg[pos + 1]
            hops += 1
            assert hops < 30, "name compression pointers loop"
            continue
        if size == 0:
            return ".".join(labels).lower(), (pos + 1 if end is None else end)
        labels.append(msg[pos + 1 : pos + 1 + size].decode("ascii"))
        pos += 1 + size


def _parse(msg):
    """Header fields and answer records; A rdata is a dotted quad, CNAME rdata a name."""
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
            data = ".".join(str(b) for b in msg[pos : pos + 4])
        elif rtype == _TYPE_CNAME:
            data = _read_name(msg, pos)[0]
        pos += length
        answers.append({"name": name, "type": rtype, "ttl": ttl, "data": data})
    return {
        "id": qid,
        "rcode": flags & 0xF,
        "answers": answers,
        "addresses": sorted(a["data"] for a in answers if a["type"] == _TYPE_A),
    }


def _ask(ctx, stage, name):
    """One A query for ``name`` to the VPC resolver through the in-VPC function, logged."""
    query = _encode_query(name)
    reply = None
    try:
        resp = stage["lam"].invoke(
            FunctionName=stage["fn"],
            Payload=json.dumps(
                {"server": stage["resolver"], "query": base64.b64encode(query).decode()}
            ).encode(),
        )
        body = json.loads(resp["Payload"].read())
        assert not resp.get("FunctionError"), f"the relay function failed to run: {body!r}"
        assert "reply" in body, f"the query for {name} got no reply: {body.get('error')!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="vpc", service="elasticache")
    parsed = _parse(reply)
    assert parsed["id"] == struct.unpack(">H", query[:2])[0], (
        f"the reply for {name} carries id {parsed['id']!r}, not the query's"
    )
    return parsed


def _only_address(res, name, what):
    """The single A address a successful answer for ``name`` carries."""
    assert res["rcode"] == 0, f"{what} {name} answered rcode {res['rcode']!r}, expected 0"
    assert len(res["addresses"]) == 1, (
        f"{what} {name} answered {res['addresses']!r} ({res['answers']!r}), expected one address"
    )
    return res["addresses"][0]


# ---- the replication group and its in-VPC vantage ----------------------------------------------


def _describe_rg(ec, rg_id):
    try:
        found = ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"]
    except ClientError as exc:
        if _code(exc) == "ReplicationGroupNotFoundFault":
            return None
        raise
    return found[0] if found else None


def _members(rg):
    groups = rg["NodeGroups"]
    assert len(groups) == 1, f"expected one node group, got {len(groups)}"
    return [
        {
            "id": m["CacheClusterId"],
            "role": m.get("CurrentRole"),
            "az": m.get("PreferredAvailabilityZone"),
            "host": (m.get("ReadEndpoint") or {}).get("Address"),
        }
        for m in groups[0]["NodeGroupMembers"]
    ]


def _ready(rg, nodes):
    if rg is None or rg["Status"] != "available":
        return False
    members = _members(rg)
    return len(members) == nodes and all(m["host"] and m["role"] and m["az"] for m in members)


def _delete_rg(ec, rg_id, *, budget_s=_RG_GONE_S):
    """Delete the group and wait until it no longer exists."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        current = _describe_rg(ec, rg_id)
        if current is None:
            return
        if current["Status"] != "deleting":
            try:
                ec.delete_replication_group(ReplicationGroupId=rg_id, RetainPrimaryCluster=False)
            except ClientError as exc:
                if _code(exc) == "ReplicationGroupNotFoundFault":
                    return
                if _code(exc) != "InvalidReplicationGroupState":
                    raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"replication group {rg_id} still exists after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _delete_subnet_group(ec, name):
    """The group is held until the deleted replication group has released it."""
    pause = 2.0
    for attempt in range(10):
        try:
            ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
            return
        except ClientError as exc:
            if _code(exc) == "CacheSubnetGroupNotFoundFault":
                return
            if _code(exc) != "CacheSubnetGroupInUse" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _relay(ctx, net, tag):
    """A function in the VPC's public subnets with only the VPC-access execution policy."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-ecdns-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": tag}],
    )["Role"]["Arn"]

    def drop_role():
        try:
            iam.detach_role_policy(RoleName=role, PolicyArn=_VPC_ACCESS_POLICY)
        except ClientError as exc:
            if _code(exc) != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_teardown(drop_role, "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_VPC_ACCESS_POLICY)

    fn = ctx.unique_name("sim2real-ecdns-fn-")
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
                VpcConfig={
                    "SubnetIds": list(net.subnet_ids[:2]),
                    "SecurityGroupIds": [net.security_group_id],
                },
                Tags={"sim2real": tag},
            )
            break
        except ClientError as exc:
            message = exc.response["Error"]["Message"]
            # A new role is not assumable, and its policy not effective, for a few seconds.
            retriable = _code(exc) == "InvalidParameterValueException" and (
                "cannot be assumed" in message or "does not have permissions" in message
            )
            if not retriable or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    return lam, fn


def _stage(ctx, tag, nodes, failover):
    """Create a cluster-mode-disabled group of ``nodes`` nodes over the private subnets and an
    in-VPC query function, and wait until the group is available."""
    ec = ctx.client("elasticache")
    net = ctx.network(private=True)
    zones = list(net.private_subnet_ids[:2])
    cidrs = {
        s["AvailabilityZone"]: s["CidrBlock"]
        for s in ctx.client("ec2").describe_subnets(SubnetIds=zones)["Subnets"]
    }
    assert len(cidrs) == 2, f"expected two private subnets in distinct zones, got {cidrs!r}"

    sng = ctx.unique_name("sim2real-ecdns-sng-")
    ec.create_cache_subnet_group(
        CacheSubnetGroupName=sng,
        CacheSubnetGroupDescription="sim2real endpoint DNS",
        SubnetIds=zones,
        Tags=[{"Key": "sim2real", "Value": tag}],
    )
    ctx.on_cleanup(lambda: _delete_subnet_group(ec, sng))

    rg_id = ctx.unique_name("sim2real-ecdns-")
    ec.create_replication_group(
        ReplicationGroupId=rg_id,
        ReplicationGroupDescription="sim2real endpoint DNS",
        Engine="redis",
        CacheNodeType=_NODE_TYPE,
        NumCacheClusters=nodes,
        AutomaticFailoverEnabled=failover,
        MultiAZEnabled=failover,
        CacheSubnetGroupName=sng,
        Tags=[{"Key": "sim2real", "Value": tag}],
    )
    ctx.on_cleanup(lambda: _delete_rg(ec, rg_id))

    lam, fn = _relay(ctx, net, tag)
    rg = _poll(
        lambda: _describe_rg(ec, rg_id),
        lambda g: _ready(g, nodes),
        budget_s=_budget_s(ctx, _RG_READY_S),
        what=f"replication group {rg_id} with {nodes} ready nodes",
    )
    resolver = str(ipaddress.ip_network(net.cidr).network_address + 2)
    return {
        "ec": ec, "lam": lam, "fn": fn, "rg_id": rg_id, "rg": rg,
        "cidrs": cidrs, "resolver": resolver,
    }


def _in_zone(addr, member, cidrs):
    return ipaddress.ip_address(addr) in ipaddress.ip_network(cidrs[member["az"]])

CHECK = "replication-group-node-and-reader-endpoints-resolve-to-node-addresses"
GROUP = "endpoint-dns"
TAG = "ecdns-nodes"


@tags("axis:happy-path", "cap:c2", "concern:data-plane",
      "depends:aws-managed-policy:AWSLambdaVPCAccessExecutionRole", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Inside the VPC each node endpoint of a replication group resolves to one address in its
    node's zone subnet, distinct per node, and the reader endpoint answers only addresses of the group's nodes.
    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/Replication.Endpoints.html
    """
    stage = _stage(ctx, TAG, 3, True)
    rg = stage["rg"]
    members = _members(rg)
    primaries = [m for m in members if m["role"] == "primary"]
    replicas = [m for m in members if m["role"] == "replica"]
    assert len(primaries) == 1 and len(replicas) == 2, (
        f"expected one primary and two replicas, got roles {[m['role'] for m in members]!r}"
    )

    ips = {}
    for m in members:
        res = _ask(ctx, stage, m["host"])
        addr = _only_address(res, m["host"], "node endpoint")
        assert _in_zone(addr, m, stage["cidrs"]), (
            f"node {m['id']} in zone {m['az']!r} resolved to {addr!r}, outside that zone's subnet "
            f"{stage['cidrs'][m['az']]!r}"
        )
        ips[m["id"]] = addr
    assert len(set(ips.values())) == len(members), (
        f"the {len(members)} node endpoints resolved to non-distinct addresses {ips!r}"
    )

    reader = rg["NodeGroups"][0]["ReaderEndpoint"]["Address"]
    node_ips = sorted(ips.values())
    for i in range(6):
        res = _ask(ctx, stage, reader)
        assert res["rcode"] == 0 and res["addresses"], (
            f"reader endpoint query {i} answered rcode {res['rcode']!r} with {res['answers']!r}"
        )
        stray = [a for a in res["addresses"] if a not in node_ips]
        assert not stray, (
            f"reader endpoint query {i} answered {res['addresses']!r}; {stray!r} is no node "
            f"address of the group (nodes {node_ips!r})"
        )

    _delete_rg(stage["ec"], stage["rg_id"])
    assert _describe_rg(stage["ec"], stage["rg_id"]) is None, "the replication group still exists"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
